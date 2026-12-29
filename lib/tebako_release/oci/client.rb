# frozen_string_literal: true

# Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
# All rights reserved.
# This file is a part of tamatebako

# rubocop:disable Metrics/MethodLength, Metrics/AbcSize, Metrics/ParameterLists

require "base64"
require "digest"
require "json"

module TebakoRelease
  module Oci
    # The OCI distribution v1.1 client (spec 38 §7 publish half, plus the
    # runtime-bundle card read the acceptance asserts). Mirrors
    # crates/tebako-oci/src/push.rs: write-once tag check, empty config
    # blob first, mount attempt then monolithic upload, manifest PUT with
    # the registry's digest echo verified, and the Bearer challenge dance
    # scoped `repository:<repo>:pull,push`.
    class Client # rubocop:disable Metrics/ClassLength
      Outcome = Struct.new(:tag, :layer_digest, :layer_size, :manifest_digest, :manifest_size, :origin,
                           :skipped, keyword_init: true)
      BundleCard = Struct.new(:shard, :layer_digest, :layer_sha256, :layer_size, :manifest_digest,
                              :origin, keyword_init: true)

      def initialize(transport: nil, credentials: nil, env: ENV)
        @env = env
        @transport = transport || Transport.new(env: env)
        @credentials = credentials || DockerConfig.new(env: env)
        @tokens = {}
        @realms = {}
      end

      # Place one §3 artifact under `tfs+oci://<host>/<repo>:<tag>`.
      def push_artifact(repo:, tag:, artifact_class:, annotations:, bytes:)
        layer = {
          media_type: Model.layer_media_type(artifact_class),
          digest: "sha256:#{Digest::SHA256.hexdigest(bytes)}",
          size: bytes.bytesize
        }
        manifest = Model.render_manifest(artifact_class, layer, annotations)
        manifest_digest = Digest::SHA256.hexdigest(manifest)
        origin = "#{repo}:#{tag}"
        manifest_url = manifest_url(repo, tag)
        scope = push_scope(repo)
        skipped = check_write_once(repo, tag, manifest_url, scope, artifact_class, layer, manifest_digest, origin)
        return skipped if skipped

        push_blobs(repo, scope, layer[:digest], bytes)
        put_manifest(manifest_url, scope, manifest, manifest_digest, repo, tag)
        Outcome.new(tag: tag, layer_digest: layer[:digest], layer_size: layer[:size],
                    manifest_digest: manifest_digest, manifest_size: manifest.bytesize,
                    origin: "#{repo}@sha256:#{manifest_digest}", skipped: false)
      end

      # spec 38 §5.4: resolve a runtime-bundle tag to its card — the
      # shape law, the required shard annotation, and the shard's bundle
      # pin checked against the layer digest (gates 2 and 3).
      def resolve_runtime_bundle(repo:, tag:)
        url = manifest_url(repo, tag)
        scope = pull_scope(repo)
        response, = send_with_dance(repo.host, scope) do |auth|
          @transport.request(:get, url, headers: { "Accept" => Model::MANIFEST_MT }.merge(auth))
        end
        raise classify_error(url, :manifest, "#{repo}:#{tag}", response) unless response.status == 200

        actual = Digest::SHA256.hexdigest(response.body)
        verify_digest_header(response, actual, "#{repo}:#{tag}")
        doc = Model.parse_manifest(response.body)
        validated = Model.validate_shape!(doc, expect_class: :runtime_bundle)
        card_from(repo, validated, actual)
      end

      # Fetch the one layer blob and verify its bytes against the layer
      # descriptor (the descriptor's digest IS the artifact's sha256).
      def fetch_blob_verified(repo:, layer:)
        digest = layer[:digest].to_s
        unless digest.start_with?("sha256:")
          raise OciArtifactMalformed, "OciArtifactMalformed: the layer digest #{digest.inspect} is not a sha256 digest"
        end

        hex = digest.delete_prefix("sha256:")
        url = "#{repo.scheme}://#{repo.host}/v2/#{repo.repo}/blobs/sha256:#{hex}"
        response, = send_with_dance(repo.host, pull_scope(repo)) do |auth|
          @transport.request(:get, url, headers: auth)
        end
        raise classify_error(url, :blob, "#{repo}@#{digest}", response) unless response.status == 200

        actual = Digest::SHA256.hexdigest(response.body)
        return response.body if actual.casecmp?(hex)

        raise Sha256Mismatch, "sha256 mismatch for #{repo}@#{digest}: expected #{digest}, got sha256:#{actual}"
      end

      private

      def card_from(repo, validated, manifest_digest)
        shard = validated[:annotations][:runtime_shard]
        if shard.nil? || shard.strip.empty?
          raise OciArtifactMalformed,
                "OciArtifactMalformed: #{repo} @sha256:#{manifest_digest}: the runtime-bundle manifest carries no " \
                "org.tebako.runtime.shard annotation — the shard ride is required (spec 38 §5.4); a torn publish"
        end

        layer = validated[:layer]
        unless layer[:digest].start_with?("sha256:")
          raise OciArtifactMalformed,
                "OciArtifactMalformed: the bundle layer digest #{layer[:digest].inspect} is not a sha256 digest"
        end

        layer_sha256 = layer[:digest].delete_prefix("sha256:")
        verify_shard_pin(repo, shard, layer[:digest])
        BundleCard.new(shard: shard, layer_digest: layer[:digest], layer_sha256: layer_sha256,
                       layer_size: layer[:size], manifest_digest: manifest_digest,
                       origin: "#{repo}@sha256:#{manifest_digest}")
      end

      # spec 38 §5.4 gate 2/3: the shard MUST declare a bundle block and
      # its bundle pin MUST agree with the layer digest.
      def verify_shard_pin(repo, shard, layer_digest)
        doc = JSON.parse(shard.dup.force_encoding(Encoding::UTF_8))
        unless doc.is_a?(Hash)
          raise OciArtifactMalformed, "OciArtifactMalformed: #{repo}: the shard annotation is not a JSON object"
        end

        bundle = doc["bundle"]
        unless bundle.is_a?(Hash)
          raise OciArtifactMalformed,
                "OciArtifactMalformed: #{repo}: the shard declares no bundle block — a per-file-era shard over OCI " \
                "is the bundle-era-only refusal (spec 38 §5.4), never a per-file fallback"
        end

        pinned = bundle["sha256"].to_s
        return if pinned.casecmp?(layer_digest.delete_prefix("sha256:"))

        raise Sha256Mismatch,
              "sha256 mismatch for #{repo}: the shard's bundle pin is sha256:#{pinned}, the layer descriptor is " \
              "#{layer_digest} (spec 38 §5.4)"
      rescue JSON::ParserError => e
        raise OciArtifactMalformed,
              "OciArtifactMalformed: #{repo}: the shard annotation is not valid JSON: #{e.message}"
      end

      def verify_digest_header(response, actual, origin)
        served = response.header("docker-content-digest")
        return if served.nil?

        served_hex = served.sub(/\Asha256:/, "")
        return if served_hex.casecmp?(actual)

        raise Sha256Mismatch, "sha256 mismatch for #{origin}: expected #{served}, got sha256:#{actual}"
      end

      # Spec 38 §7 step 1: a 404 is a fresh tag; a standing manifest
      # whose digest equals this manifest's is the idempotent skip;
      # anything else is the named write-once conflict.
      def check_write_once(repo, tag, url, scope, artifact_class, layer, manifest_digest, origin)
        response, = send_with_dance(repo.host, scope) do |auth|
          @transport.request(:get, url, headers: { "Accept" => Model::MANIFEST_MT }.merge(auth))
        end
        case response.status
        when 404
          nil
        when 200
          existing = existing_manifest_digest(response)
          unless existing.casecmp?(manifest_digest)
            raise tag_conflict(repo, tag, existing, manifest_digest,
                               artifact_class)
          end

          Outcome.new(tag: tag, layer_digest: layer[:digest], layer_size: layer[:size],
                      manifest_digest: manifest_digest, manifest_size: 0,
                      origin: "#{repo}@sha256:#{manifest_digest}", skipped: true)
        else
          raise classify_error(url, :manifest, origin, response)
        end
      end

      def existing_manifest_digest(response)
        header = response.header("docker-content-digest")
        return header.sub(/\Asha256:/, "") if header && !header.empty?

        Digest::SHA256.hexdigest(response.body)
      end

      def tag_conflict(repo, tag, existing, attempted, artifact_class)
        if artifact_class == :signature
          OciTagConflict.new(
            "OciTagConflict: #{repo} tag '#{tag}' already points at sha256:#{existing} — pushing sha256:#{attempted} " \
            "would move the tag (write-once, spec 38 §7); a signature tag is keyed by the signed blob's digest — " \
            "re-attest deliberately (signature-class tags only) or publish a new version"
          )
        else
          OciTagConflict.new(
            "OciTagConflict: #{repo} tag '#{tag}' already points at sha256:#{existing} — pushing sha256:#{attempted} " \
            "would move the tag (write-once, spec 38 §7); re-publish of identical bytes is an idempotent skip, " \
            "otherwise publish a new version or a new tag"
          )
        end
      end

      def push_blobs(repo, scope, layer_digest, bytes)
        push_blob(repo, scope, Model::EMPTY_CONFIG_DIGEST, Model::EMPTY_CONFIG_BYTES)
        push_blob(repo, scope, layer_digest, bytes)
      end

      def push_blob(repo, scope, digest, bytes)
        mount_url = "#{repo.scheme}://#{repo.host}/v2/#{repo.repo}/blobs/uploads/?mount=#{digest}" \
                    "&from=#{Repo.urlencode(repo.repo)}"
        response, = send_with_dance(repo.host, scope) do |auth|
          @transport.request(:post, mount_url, headers: auth, body: "")
        end
        case response.status
        when 201
          nil
        when 202
          location = response.header("location")
          if location.nil?
            raise OciArtifactMalformed,
                  "OciArtifactMalformed: #{repo}: the blob upload session's 202 carries no Location header"
          end

          upload = resolve_location(repo, location)
          separator = upload.include?("?") ? "&" : "?"
          upload_url = "#{upload}#{separator}digest=#{digest}"
          put_response, = send_with_dance(repo.host, scope) do |auth|
            @transport.request(:put, upload_url, headers: { "Content-Type" => "application/octet-stream" }.merge(auth),
                                                 body: bytes)
          end
          raise classify_error(upload_url, :blob, "#{repo}@#{digest}", put_response) unless put_response.status == 201
        else
          raise classify_error(mount_url, :blob, "#{repo}@#{digest}", response)
        end
      end

      def resolve_location(repo, location)
        return "#{repo.scheme}://#{repo.host}#{location}" if location.start_with?("/")

        if location.start_with?("https://", "http://")
          location_host = Repo.url_host(location)
          unless location_host.casecmp?(repo.host)
            raise OciArtifactMalformed,
                  "OciArtifactMalformed: #{location}: the registry's upload Location names the foreign host " \
                  "#{location_host} — the push credential never rides cross-host"
          end
          if location.start_with?("http://") && repo.scheme != "http"
            raise OciInsecureTransport,
                  "OciInsecureTransport: the token realm #{location} is neither https:// nor a loopback http:// URL " \
                  "— plain-HTTP registries do not exist (spec 38 §8)"
          end
          return location
        end

        raise OciArtifactMalformed,
              "OciArtifactMalformed: #{location}: the blob upload session's Location is neither an absolute URL nor " \
              "a root-relative path"
      end

      def put_manifest(url, scope, manifest, manifest_digest, repo, tag)
        response, = send_with_dance(repo.host, scope) do |auth|
          @transport.request(:put, url, headers: { "Content-Type" => Model::MANIFEST_MT }.merge(auth), body: manifest)
        end
        raise classify_error(url, :manifest, "#{repo}:#{tag}", response) unless (200..202).cover?(response.status)

        served = response.header("docker-content-digest")
        return if served.nil?

        served_hex = served.sub(/\Asha256:/, "")
        return if served_hex.casecmp?(manifest_digest)

        raise Sha256Mismatch,
              "sha256 mismatch for #{repo}:#{tag}: expected sha256:#{manifest_digest}, got #{served}"
      end

      # The §6 dance: per-process (client-lifetime) token cache keyed by
      # (realm, service, scope, credential class); a 401 against a token
      # evicts it and re-challenges ONCE, then fails named.
      def send_with_dance(host, scope)
        klass = registry_class(host)
        info = @realms[host]
        token = info ? @tokens[token_key(info[0], info[1], scope, klass)] : nil
        dances = 0
        loop do
          auth = token ? { "Authorization" => "Bearer #{token}" } : {}
          response = yield(auth)
          return [response, klass] unless response.status == 401

          if dances > 1
            raise CredentialRequired,
                  "CredentialRequired: #{host} refused the presented (or absent) credential (class: #{klass})"
          end

          @tokens.delete(token_key(info[0], info[1], scope, klass)) if token && info
          token = dance(host, response.header("www-authenticate"), scope)
          info = @realms[host]
          dances += 1
        end
      end

      def registry_class(host)
        credential = @credentials.credential_for(host)
        credential ? credential.klass : "anonymous"
      end

      def dance(host, www_authenticate, default_scope)
        if www_authenticate.nil? || www_authenticate.empty?
          raise OciTokenChallengeInvalid, "OciTokenChallengeInvalid: the 401 carries no WWW-Authenticate header"
        end

        parsed = Challenge.parse(www_authenticate)
        if parsed.nil?
          raise OciTokenChallengeInvalid,
                "OciTokenChallengeInvalid: the 401's challenge carries no Bearer scheme ('#{www_authenticate}') — " \
                "a Basic-only registry is not the distribution spec's shape"
        end

        scope = parsed.scope || default_scope
        realm = parsed.realm
        realm_host = Repo.url_host(realm)
        verify_realm_transport(realm, realm_host)
        credential = realm_credential(host, realm_host)
        klass = credential ? credential.klass : "anonymous"
        key = token_key(realm, parsed.service, scope, klass)
        return @tokens[key] if @tokens.key?(key)

        token = mint_token(parsed, realm, realm_host, scope, credential)
        @tokens[key] = token
        @realms[host] = [realm, parsed.service]
        token
      end

      def verify_realm_transport(realm, realm_host)
        ok = realm.start_with?("https://") ||
             (realm.start_with?("http://") && Repo.loopback_host?(realm_host) &&
              Repo.scheme_for(realm_host, env: @env) == "http")
        return if ok

        raise OciInsecureTransport,
              "OciInsecureTransport: the token realm #{realm} is neither https:// nor a loopback http:// URL — " \
              "plain-HTTP registries do not exist (spec 38 §8)"
      end

      def realm_credential(host, realm_host)
        if realm_host.casecmp?(host)
          @credentials.credential_for(host)
        else
          credential = @credentials.realm_credential_for(realm_host)
          return credential if credential

          raise OciCrossHostAuthRefused,
                "OciCrossHostAuthRefused: #{host}'s token realm lives on the foreign host #{realm_host}, and no " \
                "static credential entry covers #{realm_host} — credentials never leak across hosts"
        end
      end

      def mint_token(parsed, realm, realm_host, scope, credential)
        url = token_url(realm, parsed.service, scope)
        headers = if credential
                    { "Authorization" => "Basic #{Base64.strict_encode64(credential.user_pass)}" }
                  else
                    {}
                  end
        response = @transport.request(:get, url, headers: headers)
        case response.status
        when 200
          token_from_body(url, response.body)
        when 401, 403
          raise CredentialRequired,
                "CredentialRequired: #{realm_host} refused the presented (or absent) credential" \
                "#{" (class: #{credential.klass})" if credential}"
        else
          raise OciTokenChallengeInvalid,
                "OciTokenChallengeInvalid: the token endpoint #{url} answered HTTP #{response.status}"
        end
      end

      def token_url(realm, service, scope)
        url = realm.dup
        if service
          separator = url.include?("?") ? "&" : "?"
          url << "#{separator}service=#{Repo.urlencode(service)}"
        end
        separator = url.include?("?") ? "&" : "?"
        url << "#{separator}scope=#{Repo.urlencode(scope)}"
        url
      end

      def token_from_body(url, body)
        doc = JSON.parse(body.dup.force_encoding(Encoding::UTF_8))
        token = (doc.is_a?(Hash) && (doc["token"] || doc["access_token"])).to_s
        return token unless token.empty?

        raise OciTokenChallengeInvalid,
              "OciTokenChallengeInvalid: the token endpoint #{url} answered 200 with no token"
      rescue JSON::ParserError
        raise OciTokenChallengeInvalid,
              "OciTokenChallengeInvalid: the token endpoint #{url} answered 200 with no JSON token document"
      end

      def token_key(realm, service, scope, klass)
        [realm, service, scope, klass]
      end

      def manifest_url(repo, tag)
        "#{repo.scheme}://#{repo.host}/v2/#{repo.repo}/manifests/#{tag}"
      end

      def pull_scope(repo)
        "repository:#{repo.repo}:pull"
      end

      def push_scope(repo)
        "repository:#{repo.repo}:pull,push"
      end

      # The distribution error-body map (spec 38 §9): the `code` field
      # names the failure; a bare status falls back by endpoint kind.
      def classify_error(url, endpoint, origin, response)
        code = error_code(response.body)
        case code
        when "NAME_UNKNOWN", "MANIFEST_UNKNOWN", "TAG_INVALID"
          return OciManifestNotFound.new(
            "OciManifestNotFound: #{origin} names no manifest on the registry (repository, tag, or digest unknown)"
          )
        when "BLOB_UNKNOWN"
          return OciBlobUnknown.new("OciBlobUnknown: the registry does not hold the blob #{origin} names")
        when "UNAUTHORIZED", "DENIED"
          return CredentialRequired.new("CredentialRequired: #{origin} refused the presented credential")
        end
        case response.status
        when 404
          if endpoint == :manifest
            OciManifestNotFound.new("OciManifestNotFound: #{origin} names no manifest on the registry")
          else
            OciBlobUnknown.new("OciBlobUnknown: the registry does not hold the blob #{origin} names")
          end
        when 429
          TransportError.new("OciTransport: #{url} throttled the request (HTTP 429)")
        else
          TransportError.new("OciTransport: #{url} answered HTTP #{response.status}")
        end
      end

      def error_code(body)
        doc = JSON.parse(body.dup.force_encoding(Encoding::UTF_8))
        errors = doc.is_a?(Hash) ? doc["errors"] : nil
        return nil unless errors.is_a?(Array)

        entry = errors.find { |e| e.is_a?(Hash) && e["code"].is_a?(String) }
        entry && entry["code"]
      rescue JSON::ParserError
        nil
      end
    end
  end
end

# rubocop:enable Metrics/MethodLength, Metrics/AbcSize, Metrics/ParameterLists
