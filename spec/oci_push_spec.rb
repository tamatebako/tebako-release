# frozen_string_literal: true

require "spec_helper"
require "base64"
require "digest"
require "json"

RSpec.describe "OCI distribution push (spec 38 §7)" do
  let(:model) { TebakoRelease::Oci::Model }
  let(:repo) { TebakoRelease::Oci::Repo.parse("tfs+oci://registry.example/tebako-packages/tool") }
  let(:transport) { ScriptedTransport.new }
  let(:creds) { StubCredentials.new }
  let(:client) { TebakoRelease::Oci::Client.new(transport: transport, credentials: creds) }
  let(:bytes) { "the runtime bundle tar.gz bytes" }
  let(:layer_digest) { "sha256:#{Digest::SHA256.hexdigest(bytes)}" }
  let(:annotations) do
    { title: "tebako-runtime-9.9.9-ruby-3.3.9-macos-arm64.tar.gz",
      name: "tebako-runtime-ruby", version: "9.9.9", kind: "runtime",
      triplet: "aarch64-macos",
      runtime_shard: "{\"ruby_version\":\"3.3.9\"}\n" }
  end
  let(:stem) { "tebako-runtime-9.9.9-ruby-3.3.9-macos-arm64" }

  def rendered_manifest(klass = :runtime_bundle, anns = annotations, payload = bytes)
    layer = { media_type: model.layer_media_type(klass),
              digest: "sha256:#{Digest::SHA256.hexdigest(payload)}", size: payload.bytesize }
    model.render_manifest(klass, layer, anns)
  end

  def manifest_hex(klass = :runtime_bundle, anns = annotations, payload = bytes)
    Digest::SHA256.hexdigest(rendered_manifest(klass, anns, payload))
  end

  describe "the push flow" do
    it "pushes the empty config then the layer then the manifest, and returns the outcome" do
      uploads = "/v2/tebako-packages/tool/blobs/uploads"
      transport.expect(:get, "/manifests/#{stem}", status: 404)
      transport.expect(:post, "mount=#{model::EMPTY_CONFIG_DIGEST}", status: 202,
                                                                     headers: { "Location" => "#{uploads}/session-0" })
      transport.expect(:put, "session-0?digest=#{model::EMPTY_CONFIG_DIGEST}", status: 201)
      transport.expect(:post, "mount=#{layer_digest}", status: 202,
                                                       headers: { "Location" => "#{uploads}/session-1" })
      transport.expect(:put, "session-1?digest=#{layer_digest}", status: 201)
      transport.expect(:put, "/manifests/#{stem}", status: 201)

      outcome = client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                                     annotations: annotations, bytes: bytes)

      expect(transport.pending?).to be(false)
      reqs = transport.requests
      expect(reqs.length).to eq(6)
      expect(reqs[0][:headers]["Accept"]).to eq(model::MANIFEST_MT)
      expect(reqs[1][:body]).to eq("")
      expect(reqs[2][:body]).to eq("{}")
      expect(reqs[2][:headers]["Content-Type"]).to eq("application/octet-stream")
      expect(reqs[3][:body]).to eq("")
      expect(reqs[4][:body]).to eq(bytes)
      expect(reqs[4][:url]).to start_with("https://registry.example/v2/tebako-packages/tool/blobs/uploads/session-1?digest=")
      expect(reqs[5][:body]).to eq(rendered_manifest)
      expect(reqs[5][:headers]["Content-Type"]).to eq(model::MANIFEST_MT)

      hex = manifest_hex
      expect(outcome.skipped).to be(false)
      expect(outcome.tag).to eq(stem)
      expect(outcome.layer_digest).to eq(layer_digest)
      expect(outcome.layer_size).to eq(bytes.bytesize)
      expect(outcome.manifest_digest).to eq(hex)
      expect(outcome.origin).to eq("tfs+oci://registry.example/tebako-packages/tool@sha256:#{hex}")
    end

    it "skips the blob PUTs when the mount hits (201)" do
      transport.expect(:get, "/manifests/#{stem}", status: 404)
      transport.expect(:post, "blobs/uploads/?mount=", status: 201)
      transport.expect(:post, "blobs/uploads/?mount=", status: 201)
      transport.expect(:put, "/manifests/#{stem}", status: 201)

      outcome = client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                                     annotations: annotations, bytes: bytes)

      expect(outcome.skipped).to be(false)
      expect(transport.requests.length).to eq(4)
      expect(transport.requests[1][:url]).to include("&from=tebako-packages%2Ftool")
    end

    it "is the idempotent skip when the tag already names these bytes (nothing uploaded)" do
      manifest = rendered_manifest
      transport.expect(:get, "/manifests/#{stem}", status: 200,
                                                   headers: { "Docker-Content-Digest" => "sha256:#{manifest_hex}" },
                                                   body: manifest)

      outcome = client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                                     annotations: annotations, bytes: bytes)

      expect(outcome.skipped).to be(true)
      expect(outcome.manifest_digest).to eq(manifest_hex)
      expect(transport.requests.length).to eq(1)
    end

    it "refuses a different digest at the tag by name (write-once) with no uploads" do
      other = "9" * 64
      transport.expect(:get, "/manifests/#{stem}", status: 200,
                                                   headers: { "Docker-Content-Digest" => "sha256:#{other}" },
                                                   body: rendered_manifest)

      expect do
        client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                             annotations: annotations, bytes: bytes)
      end.to raise_error(TebakoRelease::Oci::OciTagConflict) { |err|
        expect(err.message).to include("OciTagConflict")
        expect(err.message).to include("tag '#{stem}'")
        expect(err.message).to include("sha256:#{other}")
        expect(err.message).to include("sha256:#{manifest_hex}")
      }
      expect(transport.requests.length).to eq(1)
    end

    it "falls back to the served body's own hash when the registry gives no digest header" do
      transport.expect(:get, "/manifests/#{stem}", status: 200, body: "{}")

      expect do
        client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                             annotations: annotations, bytes: bytes)
      end.to raise_error(TebakoRelease::Oci::OciTagConflict, /OciTagConflict/)
    end

    it "names the re-attest path on a signature-class conflict" do
      other = "8" * 64
      tag = "sha256-#{Digest::SHA256.hexdigest(bytes)}.asc"
      transport.expect(:get, "/manifests/#{tag}", status: 200,
                                                  headers: {
                                                    "Docker-Content-Digest" => "sha256:#{other}"
                                                  }, body: "{}")
      sig_annotations = { title: "bundle.tar.gz.asc", signature_keyid: "0123456789abcdef",
                          signature_subject: "sha256:#{Digest::SHA256.hexdigest(bytes)}" }

      expect do
        client.push_artifact(repo: repo, tag: tag,
                             artifact_class: :signature, annotations: sig_annotations, bytes: "asc-bytes")
      end.to raise_error(TebakoRelease::Oci::OciTagConflict, /re-attest/)
    end

    it "verifies the registry's manifest digest echo and refuses a disagreement" do
      transport.expect(:get, "/manifests/#{stem}", status: 404)
      transport.expect(:post, "blobs/uploads/?mount=", status: 201)
      transport.expect(:post, "blobs/uploads/?mount=", status: 201)
      transport.expect(:put, "/manifests/#{stem}", status: 201,
                                                   headers: { "Docker-Content-Digest" => "sha256:#{"0" * 64}" })

      expect do
        client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                             annotations: annotations, bytes: bytes)
      end.to raise_error(TebakoRelease::Oci::Sha256Mismatch, /sha256 mismatch/)
    end

    it "refuses a 202 upload Location naming a foreign host (credential confinement)" do
      transport.expect(:get, "/manifests/#{stem}", status: 404)
      transport.expect(:post, "blobs/uploads/?mount=", status: 202,
                                                       headers: {
                                                         "Location" => "https://evil.example/v2/x/blobs/uploads/s1"
                                                       })

      expect do
        client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                             annotations: annotations, bytes: bytes)
      end.to raise_error(TebakoRelease::Oci::OciArtifactMalformed, /foreign host evil\.example/)
    end

    it "maps a distribution error code by name (NAME_UNKNOWN → OciManifestNotFound)" do
      transport.expect(:get, "/manifests/#{stem}", status: 400,
                                                   body: JSON.generate({ "errors" => [{ "code" => "NAME_UNKNOWN" }] }))

      expect do
        client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                             annotations: annotations, bytes: bytes)
      end.to raise_error(TebakoRelease::Oci::OciManifestNotFound, /OciManifestNotFound/)
    end
  end

  describe "the Bearer token dance (spec 38 §6)" do
    let(:creds) { StubCredentials.new(registry: StubCredentials.pair("user:pass")) }

    it "answers the challenge at the pull,push scope, rides the bearer, and caches it" do
      bearer = 'Bearer realm="https://registry.example/token",service="registry.example"'
      transport.expect(:get, "/manifests/#{stem}", status: 401,
                                                   headers: { "WWW-Authenticate" => bearer })
      transport.expect(:get, "/token?", status: 200, body: JSON.generate({ "token" => "tok-p" }))
      transport.expect(:get, "/manifests/#{stem}", status: 404)
      transport.expect(:post, "blobs/uploads/?mount=", status: 201)
      transport.expect(:post, "blobs/uploads/?mount=", status: 201)
      transport.expect(:put, "/manifests/#{stem}", status: 201)

      client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                           annotations: annotations, bytes: bytes)

      token_req = transport.requests[1]
      expect(token_req[:url]).to include("scope=repository%3Atebako-packages%2Ftool%3Apull%2Cpush")
      expect(token_req[:url]).to include("service=registry.example")
      expect(token_req[:headers]["Authorization"]).to eq("Basic #{Base64.strict_encode64("user:pass")}")
      expect(transport.requests[2][:headers]["Authorization"]).to eq("Bearer tok-p")
      expect(transport.requests[3][:headers]["Authorization"]).to eq("Bearer tok-p")
      expect(transport.requests[4][:headers]["Authorization"]).to eq("Bearer tok-p")
      expect(transport.requests[5][:headers]["Authorization"]).to eq("Bearer tok-p")
    end

    it "re-challenges once on a stale cached token, then fails named" do
      bearer = 'Bearer realm="https://registry.example/token"'
      transport.expect(:get, "/manifests/#{stem}", status: 401,
                                                   headers: { "WWW-Authenticate" => bearer })
      transport.expect(:get, "/token?", status: 200, body: JSON.generate({ "token" => "tok-1" }))
      bearer = 'Bearer realm="https://registry.example/token"'
      transport.expect(:get, "/manifests/#{stem}", status: 401,
                                                   headers: { "WWW-Authenticate" => bearer })
      transport.expect(:get, "/token?", status: 200, body: JSON.generate({ "token" => "tok-2" }))
      transport.expect(:get, "/manifests/#{stem}", status: 404)
      transport.expect(:post, "blobs/uploads/?mount=", status: 201)
      transport.expect(:post, "blobs/uploads/?mount=", status: 201)
      transport.expect(:put, "/manifests/#{stem}", status: 201)

      client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                           annotations: annotations, bytes: bytes)
      expect(transport.requests.count { |r| r[:url].include?("/token?") }).to eq(2)
      expect(transport.requests[4][:headers]["Authorization"]).to eq("Bearer tok-2")
    end

    it "fails named CredentialRequired after the re-challenge is spent" do
      challenge = { "WWW-Authenticate" => 'Bearer realm="https://registry.example/token"' }
      transport.expect(:get, "/manifests/#{stem}", status: 401, headers: challenge)
      transport.expect(:get, "/token?", status: 200, body: JSON.generate({ "token" => "tok-1" }))
      transport.expect(:get, "/manifests/#{stem}", status: 401, headers: challenge)
      transport.expect(:get, "/token?", status: 200, body: JSON.generate({ "token" => "tok-2" }))
      transport.expect(:get, "/manifests/#{stem}", status: 401, headers: challenge)

      expect do
        client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                             annotations: annotations, bytes: bytes)
      end.to raise_error(TebakoRelease::Oci::CredentialRequired, /CredentialRequired/)
    end

    it "refuses a foreign token realm by name and never sends the credential cross-host" do
      realm = 'Bearer realm="https://auth.other.example/token"'
      transport.expect(:get, "/manifests/#{stem}", status: 401,
                                                   headers: { "WWW-Authenticate" => realm })

      expect do
        client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                             annotations: annotations, bytes: bytes)
      end.to raise_error(TebakoRelease::Oci::OciCrossHostAuthRefused, /OciCrossHostAuthRefused/)
      expect(transport.requests.length).to eq(1)
    end

    it "refuses a plain-HTTP token realm on a remote host" do
      realm = 'Bearer realm="http://registry.example/token"'
      transport.expect(:get, "/manifests/#{stem}", status: 401,
                                                   headers: { "WWW-Authenticate" => realm })

      expect do
        client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                             annotations: annotations, bytes: bytes)
      end.to raise_error(TebakoRelease::Oci::OciInsecureTransport, /OciInsecureTransport/)
    end

    it "refuses a Basic-only challenge by name" do
      basic = 'Basic realm="registry"'
      transport.expect(:get, "/manifests/#{stem}", status: 401,
                                                   headers: { "WWW-Authenticate" => basic })

      expect do
        client.push_artifact(repo: repo, tag: stem, artifact_class: :runtime_bundle,
                             annotations: annotations, bytes: bytes)
      end.to raise_error(TebakoRelease::Oci::OciTokenChallengeInvalid, /OciTokenChallengeInvalid/)
    end
  end

  it "refuses a malformed loopback scheme override by name" do
    loopback = TebakoRelease::Oci::Repo.parse("tfs+oci://127.0.0.1:5000/ns/tool",
                                              env: { "TEBAKO_OCI_LOOPBACK_SCHEME" => "ftp" })
    loopback_client = TebakoRelease::Oci::Client.new(transport: transport, credentials: creds)
    expect do
      loopback_client.push_artifact(repo: loopback, tag: "1.0", artifact_class: :runtime_bundle,
                                    annotations: annotations, bytes: bytes)
    end.to raise_error(TebakoRelease::Oci::OciLoopbackSchemeInvalid, /OciLoopbackSchemeInvalid/)
  end

  describe "the runtime-bundle card read (spec 38 §5.4)" do
    let(:shard) do
      "#{JSON.generate({ "ruby_version" => "3.3.9", "tebako_version" => "9.9.9", "platform" => "macos-arm64",
                         "bundle" => { "filename" => "#{stem}.tar.gz",
                                       "sha256" => Digest::SHA256.hexdigest(bytes) } })}\n"
    end
    let(:bundle_annotations) { annotations.merge(runtime_shard: shard) }
    let(:manifest) { rendered_manifest(:runtime_bundle, bundle_annotations) }
    let(:manifest_digest) { Digest::SHA256.hexdigest(manifest) }

    def script_manifest(body: manifest, digest: manifest_digest)
      transport.expect(:get, "/manifests/#{stem}", status: 200,
                                                   headers: { "Docker-Content-Digest" => "sha256:#{digest}" },
                                                   body: body)
    end

    it "returns the shard verbatim, the layer digest and the digest-pinned origin" do
      script_manifest
      card = client.resolve_runtime_bundle(repo: repo, tag: stem)
      expect(card.shard).to eq(shard)
      expect(card.layer_digest).to eq(layer_digest)
      expect(card.layer_sha256).to eq(Digest::SHA256.hexdigest(bytes))
      expect(card.layer_size).to eq(bytes.bytesize)
      expect(card.manifest_digest).to eq(manifest_digest)
      expect(card.origin).to eq("tfs+oci://registry.example/tebako-packages/tool@sha256:#{manifest_digest}")
    end

    it "refuses a manifest without the shard annotation by name" do
      bare = rendered_manifest(:runtime_bundle, annotations.except(:runtime_shard))
      script_manifest(body: bare, digest: Digest::SHA256.hexdigest(bare))
      expect { client.resolve_runtime_bundle(repo: repo, tag: stem) }
        .to raise_error(TebakoRelease::Oci::OciArtifactMalformed, /runtime\.shard/)
    end

    it "refuses a per-file-era shard (no bundle block) as the bundle-era-only error" do
      per_file = "#{JSON.generate({ "ruby_version" => "3.3.9", "platform" => "macos-arm64" })}\n"
      body = rendered_manifest(:runtime_bundle, annotations.merge(runtime_shard: per_file))
      script_manifest(body: body, digest: Digest::SHA256.hexdigest(body))
      expect { client.resolve_runtime_bundle(repo: repo, tag: stem) }
        .to raise_error(TebakoRelease::Oci::OciArtifactMalformed, /bundle-era-only/)
    end

    it "refuses a layer digest that disagrees with the shard's bundle pin by name" do
      wrong = "#{JSON.generate({ "bundle" => { "sha256" => "0" * 64 } })}\n"
      body = rendered_manifest(:runtime_bundle, annotations.merge(runtime_shard: wrong))
      script_manifest(body: body, digest: Digest::SHA256.hexdigest(body))
      expect { client.resolve_runtime_bundle(repo: repo, tag: stem) }
        .to raise_error(TebakoRelease::Oci::Sha256Mismatch, /shard's bundle pin/)
    end

    it "refuses a served manifest whose digest header disagrees with its bytes" do
      script_manifest(digest: "0" * 64)
      expect { client.resolve_runtime_bundle(repo: repo, tag: stem) }
        .to raise_error(TebakoRelease::Oci::Sha256Mismatch, /sha256 mismatch/)
    end

    it "verifies a fetched blob against the layer descriptor and refuses a tampered body" do
      layer = { digest: layer_digest }
      transport.expect(:get, "/blobs/#{layer_digest}", status: 200, body: bytes)
      expect(client.fetch_blob_verified(repo: repo, layer: layer)).to eq(bytes)

      corrupted = ScriptedTransport.new
      corrupted.expect(:get, "/blobs/#{layer_digest}", status: 200, body: "tampered")
      client2 = TebakoRelease::Oci::Client.new(transport: corrupted, credentials: creds)
      expect { client2.fetch_blob_verified(repo: repo, layer: layer) }
        .to raise_error(TebakoRelease::Oci::Sha256Mismatch, /sha256 mismatch/)
    end
  end

  describe "the runtime publisher lane" do
    let(:config) do
      TebakoRelease::Config.new(repo: "tamatebako/tebako-runtime-ruby", language: "ruby",
                                contract_yml: File.join(REPO_ROOT, "spec", "fixtures", "contract.yml"),
                                adapter: BundleSpecAdapter.new)
    end
    let(:env) { { "OCI_REPO" => "tfs+oci://registry.example/tamatebako/tebako-runtime-ruby" } }
    let(:publisher) do
      injected = TebakoRelease::Oci::Client.new(transport: transport, credentials: creds)
      TebakoRelease::Oci::Publisher.new(config: config, env: env, client: injected)
    end
    let(:shard_json) do
      "#{JSON.generate({ "tebako_version" => "9.9.9", "ruby_version" => "3.3.9", "platform" => "macos-arm64",
                         "filename" => stem,
                         "bundle" => { "filename" => "#{stem}.tar.gz",
                                       "sha256" => Digest::SHA256.hexdigest(bytes),
                                       "size_bytes" => bytes.bytesize } })}\n"
    end

    def script_fresh_push(tag)
      transport.expect(:get, "/manifests/#{tag}", status: 404)
      transport.expect(:post, "blobs/uploads/?mount=", status: 201)
      transport.expect(:post, "blobs/uploads/?mount=", status: 201)
      transport.expect(:put, "/manifests/#{tag}", status: 201)
    end

    it "is dormant when OCI_REPO is configured nowhere (env or config)" do
      quiet = TebakoRelease::Oci::Publisher.new(config: config, env: { "DOCKER_CONFIG" => "/nonexistent" })
      expect(quiet.enabled?).to be(false)
      expect do
        quiet.push_runtime_bundle(stem: stem, bundle_filename: "#{stem}.tar.gz",
                                  bundle_bytes: bytes, shard_json: shard_json)
      end
        .to raise_error(TebakoRelease::Error, /not configured/)
    end

    it "reads the destination from config when env is unset" do
      configured = TebakoRelease::Config.new(repo: "x/y", language: "ruby",
                                             oci_repo: "tfs+oci://registry.example/ns/repo")
      built = TebakoRelease::Oci::Publisher.new(config: configured, env: {})
      expect(built.enabled?).to be(true)
      expect(built.repo.to_s).to eq("tfs+oci://registry.example/ns/repo")
    end

    it "pushes the bundle artifact under the bundle STEM tag with the shard verbatim and identity annotations" do
      script_fresh_push(stem)
      outcome = publisher.push_runtime_bundle(stem: stem, bundle_filename: "#{stem}.tar.gz",
                                              bundle_bytes: bytes, shard_json: shard_json)

      expect(outcome.tag).to eq(stem)
      manifest = JSON.parse(transport.requests.last[:body])
      expect(manifest["artifactType"]).to eq("application/vnd.tebako.runtime-bundle.v1")
      expect(manifest["layers"].length).to eq(1)
      expect(manifest["layers"][0]["mediaType"]).to eq("application/vnd.tebako.runtime-bundle.v1+tar.gz")
      expect(manifest["layers"][0]["digest"]).to eq(layer_digest)
      expect(manifest["layers"][0]["size"]).to eq(bytes.bytesize)
      expect(manifest["annotations"]["org.opencontainers.image.title"]).to eq("#{stem}.tar.gz")
      expect(manifest["annotations"]["org.tebako.runtime.shard"]).to eq(shard_json)
      expect(manifest["annotations"]["org.tebako.name"]).to eq("tebako-runtime-ruby")
      expect(manifest["annotations"]["org.tebako.version"]).to eq("9.9.9")
      expect(manifest["annotations"]["org.tebako.kind"]).to eq("runtime")
      expect(manifest["annotations"]["org.tebako.triplet"]).to eq("aarch64-macos")
    end

    it "pushes the signature siblings under sha256-<bundle hex>.asc and .pqc.asc with the model annotations" do
      bundle_hex = Digest::SHA256.hexdigest(bytes)
      classical = "asc-bytes"
      pqc = "pqc-asc-bytes"
      script_fresh_push("sha256-#{bundle_hex}.asc")
      first = publisher.push_signature(bundle_filename: "#{stem}.tar.gz", signed_blob_hex: bundle_hex,
                                       asc_title: "#{stem}.tar.gz.asc", asc_bytes: classical,
                                       keyid: "0123456789abcdef")
      expect(first.tag).to eq("sha256-#{bundle_hex}.asc")

      script_fresh_push("sha256-#{bundle_hex}.pqc.asc")
      second = publisher.push_signature(bundle_filename: "#{stem}.tar.gz", signed_blob_hex: bundle_hex,
                                        asc_title: "#{stem}.tar.gz.pqc.asc", asc_bytes: pqc,
                                        keyid: "0123456789abcdef", pqc: true)
      expect(second.tag).to eq("sha256-#{bundle_hex}.pqc.asc")

      classical_manifest = JSON.parse(transport.requests[3][:body])
      expect(classical_manifest["artifactType"]).to eq("application/vnd.tebako.signature.v1")
      expect(classical_manifest["layers"][0]["mediaType"]).to eq("application/vnd.tebako.signature.v1+asc")
      expect(classical_manifest["layers"][0]["digest"]).to eq("sha256:#{Digest::SHA256.hexdigest(classical)}")
      expect(classical_manifest["annotations"]["org.opencontainers.image.title"]).to eq("#{stem}.tar.gz.asc")
      expect(classical_manifest["annotations"]["org.tebako.signature.subject"]).to eq("sha256:#{bundle_hex}")
      expect(classical_manifest["annotations"]["org.tebako.signature.keyid"]).to eq("0123456789abcdef")

      pqc_manifest = JSON.parse(transport.requests.last[:body])
      expect(pqc_manifest["layers"][0]["digest"]).to eq("sha256:#{Digest::SHA256.hexdigest(pqc)}")
      expect(pqc_manifest["annotations"]["org.opencontainers.image.title"]).to eq("#{stem}.tar.gz.pqc.asc")
    end

    it "refuses a malformed signing keyid by name" do
      script_fresh_push("sha256-#{Digest::SHA256.hexdigest(bytes)}.asc")
      expect do
        publisher.push_signature(bundle_filename: "#{stem}.tar.gz", signed_blob_hex: Digest::SHA256.hexdigest(bytes),
                                 asc_title: "x.asc", asc_bytes: "asc", keyid: "NOT-A-KEYID")
      end.to raise_error(TebakoRelease::Error, /16-lowercase-hex PRIMARY keyid/)
    end
  end
end
