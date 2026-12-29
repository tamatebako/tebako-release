# frozen_string_literal: true

# Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
# All rights reserved.
# This file is a part of tamatebako

# rubocop:disable Metrics/MethodLength, Metrics/ParameterLists

require "json"

module TebakoRelease
  module Oci
    # The runtime publish lane's OCI sink (spec 38 §7): after a leg's
    # GitHub upload/sign succeeds, the same leg pushes its runtime bundle
    # artifact under the bundle STEM tag with the shard JSON verbatim in
    # `org.tebako.runtime.shard`, plus the signature siblings
    # (`sha256-<bundle sha>.asc` and, when the PQC arm exists,
    # `.pqc.asc`). Dormant unless OCI_REPO is configured (env or config).
    class Publisher
      def self.configured_repo(config, env = ENV)
        configured = config.oci_repo.to_s.strip
        return configured unless configured.empty?

        value = env["OCI_REPO"].to_s.strip
        value.empty? ? nil : value
      end

      attr_reader :repo

      def initialize(config: TebakoRelease.config, env: ENV, client: nil)
        @config = config
        @env = env
        repo_url = self.class.configured_repo(config, env)
        @repo = repo_url.nil? ? nil : Repo.parse(repo_url, env: env)
        @client = client
      end

      def enabled?
        !@repo.nil?
      end

      # Push the leg's runtime bundle artifact (spec 38 §3 class
      # application/vnd.tebako.runtime-bundle.v1) under `stem`.
      def push_runtime_bundle(stem:, bundle_filename:, bundle_bytes:, shard_json:)
        ensure_enabled!
        annotations = runtime_bundle_annotations(bundle_filename, shard_json)
        client.push_artifact(
          repo: @repo,
          tag: Model.runtime_bundle_tag(stem),
          artifact_class: :runtime_bundle,
          annotations: annotations,
          bytes: bundle_bytes
        )
      end

      # Push one detached signature sibling of the bundle artifact under
      # its digest-derived tag (spec 38 §3): `sha256-<blob hex>.asc` or
      # the PQC arm's `sha256-<blob hex>.pqc.asc`.
      def push_signature(bundle_filename:, signed_blob_hex:, asc_title:, asc_bytes:, keyid:, pqc: false)
        ensure_enabled!
        unless keyid.to_s.match?(/\A[0-9a-f]{16}\z/)
          raise Error, "TEBAKO_RELEASE_SIGNING_KEYID must be the signer's 16-lowercase-hex PRIMARY keyid " \
                       "(spec 09 §9), got #{keyid.inspect}"
        end

        tag = pqc ? Model.pqc_signature_tag(signed_blob_hex) : Model.signature_tag(signed_blob_hex)
        annotations = {
          title: asc_title || "#{bundle_filename}#{pqc ? ".pqc.asc" : ".asc"}",
          signature_keyid: keyid,
          signature_subject: "sha256:#{signed_blob_hex}"
        }
        client.push_artifact(
          repo: @repo,
          tag: tag,
          artifact_class: :signature,
          annotations: annotations,
          bytes: asc_bytes
        )
      end

      private

      def client
        @client ||= Client.new(env: @env)
      end

      def ensure_enabled!
        return if enabled?

        raise Error, "the OCI publisher is not configured — set OCI_REPO (tfs+oci://<host>/<repo>)"
      end

      def runtime_bundle_annotations(bundle_filename, shard_json)
        shard = parse_shard(shard_json)
        annotations = {
          title: bundle_filename,
          runtime_shard: shard_json
        }
        name = runtime_name
        annotations[:name] = name if name
        version = shard["tebako_version"]
        annotations[:version] = version if version.is_a?(String) && !version.empty?
        annotations[:kind] = "runtime"
        triplet = Platform.triplet_for(shard["platform"])
        annotations[:triplet] = triplet if triplet
        annotations
      end

      def parse_shard(shard_json)
        doc = JSON.parse(shard_json.dup.force_encoding(Encoding::UTF_8))
        return doc if doc.is_a?(Hash)

        raise OciArtifactMalformed, "OciArtifactMalformed: the shard annotation is not a JSON object"
      rescue JSON::ParserError => e
        raise OciArtifactMalformed, "OciArtifactMalformed: the shard annotation is not valid JSON: #{e.message}"
      end

      # The L1 IDENTITY mirror's name (the runtime image's own identity
      # name: tebako-runtime-<language>).
      def runtime_name
        language = @config.language
        return nil if language.nil? || language.empty?

        "tebako-runtime-#{language}"
      end
    end
  end
end

# rubocop:enable Metrics/MethodLength, Metrics/ParameterLists
