# frozen_string_literal: true

require "spec_helper"
require "digest"
require "json"
require "tmpdir"

RSpec.describe "OCI model, reference and credentials (spec 38)" do
  let(:model) { TebakoRelease::Oci::Model }
  let(:repo_class) { TebakoRelease::Oci::Repo }
  let(:challenge) { TebakoRelease::Oci::Challenge }

  describe "the artifact model (spec 38 §3)" do
    it "pins the canonical empty config digest against the hasher" do
      expect(model::EMPTY_CONFIG_DIGEST).to eq("sha256:#{Digest::SHA256.hexdigest("{}")}")
      expect(model::EMPTY_CONFIG_BYTES).to eq("{}")
    end

    it "renders the deterministic runtime-bundle manifest in the Rust field order" do
      layer = { media_type: model.layer_media_type(:runtime_bundle),
                digest: "sha256:#{"d" * 64}", size: 42 }
      shard = "{\"ruby_version\":\"3.3.9\",\"bundle\":{\"sha256\":\"#{"d" * 64}\"}}\n"
      bytes = model.render_manifest(:runtime_bundle, layer,
                                    { title: "tebako-runtime-9.9.9-ruby-3.3.9-macos-arm64.tar.gz",
                                      name: "tebako-runtime-ruby", version: "9.9.9", kind: "runtime",
                                      triplet: "aarch64-macos", runtime_shard: shard })

      expect(bytes).to eq(
        '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",' \
        '"artifactType":"application/vnd.tebako.runtime-bundle.v1",' \
        "\"config\":{\"mediaType\":\"application/vnd.oci.empty.v1+json\"," \
        "\"digest\":\"#{model::EMPTY_CONFIG_DIGEST}\",\"size\":2}," \
        "\"layers\":[{\"mediaType\":\"application/vnd.tebako.runtime-bundle.v1+tar.gz\"," \
        "\"digest\":\"sha256:#{"d" * 64}\",\"size\":42}]," \
        '"annotations":{"org.opencontainers.image.title":"tebako-runtime-9.9.9-ruby-3.3.9-macos-arm64.tar.gz",' \
        '"org.tebako.name":"tebako-runtime-ruby","org.tebako.version":"9.9.9","org.tebako.kind":"runtime",' \
        "\"org.tebako.triplet\":\"aarch64-macos\",\"org.tebako.runtime.shard\":" \
        "\"#{model.json_escape(shard)}\"}}"
      )
      # determinism: the same inputs render the same bytes
      expect(model.render_manifest(:runtime_bundle, layer,
                                   { title: "tebako-runtime-9.9.9-ruby-3.3.9-macos-arm64.tar.gz",
                                     name: "tebako-runtime-ruby", version: "9.9.9", kind: "runtime",
                                     triplet: "aarch64-macos", runtime_shard: shard })).to eq(bytes)
    end

    it "round-trips through parse + validate_shape! and surfaces the layer" do
      layer = { media_type: model.layer_media_type(:signature), digest: "sha256:#{"e" * 64}", size: 7 }
      annotations = { title: "x.tar.gz.asc", signature_keyid: "0123456789abcdef",
                      signature_subject: "sha256:#{"d" * 64}" }
      bytes = model.render_manifest(:signature, layer, annotations)
      doc = model.parse_manifest(bytes)
      validated = model.validate_shape!(doc, expect_class: :signature)

      expect(validated[:class]).to eq(:signature)
      expect(validated[:layer]).to eq(layer)
      expect(validated[:annotations][:signature_keyid]).to eq("0123456789abcdef")
    end

    it "refuses a missing title annotation by name" do
      layer = { media_type: model.layer_media_type(:signature), digest: "sha256:#{"e" * 64}", size: 7 }
      expect { model.render_manifest(:signature, layer, {}) }
        .to raise_error(TebakoRelease::Oci::OciArtifactMalformed, /org\.opencontainers\.image\.title/)
    end

    it "names every shape violation (≠1 layer, foreign class, wrong media type, empty config)" do
      valid = model.render_manifest(
        :runtime_bundle,
        { media_type: model.layer_media_type(:runtime_bundle), digest: "sha256:#{"a" * 64}", size: 1 },
        { title: "x.tar.gz" }
      )
      doc = JSON.parse(valid)
      expect { model.validate_shape!(doc, expect_class: :payload) }
        .to raise_error(TebakoRelease::Oci::OciArtifactMalformed, %r{expected a application/vnd\.tebako\.tfs\.v1})

      doc["layers"] << doc["layers"][0]
      expect { model.validate_shape!(doc) }
        .to raise_error(TebakoRelease::Oci::OciArtifactMalformed, /exactly one layer/)

      doc = JSON.parse(valid)
      doc["artifactType"] = "application/vnd.foreign.thing"
      expect { model.validate_shape!(doc) }
        .to raise_error(TebakoRelease::Oci::OciArtifactMalformed, /foreign artifactType/)

      doc = JSON.parse(valid)
      doc["config"]["digest"] = "sha256:#{"b" * 64}"
      expect { model.validate_shape!(doc) }
        .to raise_error(TebakoRelease::Oci::OciArtifactMalformed, /canonical empty config/)

      doc = JSON.parse(valid)
      doc["annotations"].delete("org.opencontainers.image.title")
      expect { model.validate_shape!(doc) }
        .to raise_error(TebakoRelease::Oci::OciArtifactMalformed, /org\.opencontainers\.image\.title/)
    end

    it "derives the locked tags (bundle stem, signature siblings)" do
      stem = "tebako-runtime-9.9.9-ruby-3.3.9-macos-arm64"
      fixed = "f" * 64
      expect(model.runtime_bundle_tag(stem)).to eq(stem)
      expect(model.signature_tag(fixed)).to eq("sha256-#{fixed}.asc")
      expect(model.pqc_signature_tag(fixed)).to eq("sha256-#{fixed}.pqc.asc")
    end

    it "maps release platform ids to the spec 38 §3 triplet vocabulary" do
      expect(TebakoRelease::Platform.triplet_for("macos-arm64")).to eq("aarch64-macos")
      expect(TebakoRelease::Platform.triplet_for("linux-gnu-x86_64")).to eq("x86_64-linux-gnu")
      expect(TebakoRelease::Platform.triplet_for("windows-ucrt64")).to eq("x86_64-windows-ucrt")
    end
  end

  describe "the destination reference and transport policy (spec 38 §2/§8)" do
    it "parses tfs+oci://<host>[:port]/<repo> and refuses the bare form/selectors/uppercase" do
      repo = repo_class.parse("tfs+oci://ghcr.io/tebako-packages/metanorma")
      expect([repo.host, repo.repo]).to eq(["ghcr.io", "tebako-packages/metanorma"])
      expect(repo_class.parse("tfs+oci://127.0.0.1:5000/fixtures/tool").host).to eq("127.0.0.1:5000")

      expect { repo_class.parse("tfs:oci:ghcr.io/x/y") }
        .to raise_error(TebakoRelease::Oci::Invalid, %r{tfs\+oci://<host>/<repo>})
      expect { repo_class.parse("tfs+oci://ghcr.io/x/Y") }
        .to raise_error(TebakoRelease::Oci::Invalid, /lowercase/)
      expect { repo_class.parse("tfs+oci://ghcr.io/x/y:1.0") }
        .to raise_error(TebakoRelease::Oci::Invalid, /selector/)
      expect { repo_class.parse("tfs+oci://ghcr.io/x/y@sha256:#{"a" * 64}") }
        .to raise_error(TebakoRelease::Oci::Invalid, /selector/)
    end

    it "is HTTPS-only on remote hosts and loopback-HTTP by default with a validated TLS override" do
      remote = repo_class.parse("tfs+oci://registry.example/ns/repo")
      expect(remote.scheme).to eq("https")
      expect(repo_class.scheme_for("registry.example", env: { "TEBAKO_OCI_LOOPBACK_SCHEME" => "http" }))
        .to eq("https")

      loop_env = { "TEBAKO_OCI_LOOPBACK_SCHEME" => nil }
      %w[127.0.0.1 localhost 127.5.6.7 [::1] 127.0.0.1:5000].each do |host|
        expect(repo_class.scheme_for(host, env: loop_env)).to eq("http")
      end
      expect(repo_class.scheme_for("127.0.0.1:5000", env: { "TEBAKO_OCI_LOOPBACK_SCHEME" => " HTTPS " }))
        .to eq("https")
      expect { repo_class.scheme_for("127.0.0.1", env: { "TEBAKO_OCI_LOOPBACK_SCHEME" => "ftp" }) }
        .to raise_error(TebakoRelease::Oci::OciLoopbackSchemeInvalid, /OciLoopbackSchemeInvalid/)
    end
  end

  describe "the Bearer challenge parse (spec 38 §6)" do
    it "parses the ghcr shape and is case-insensitive and order-free" do
      parsed = challenge.parse(
        'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:tebako-packages/metanorma:pull"'
      )
      expect(parsed.realm).to eq("https://ghcr.io/token")
      expect(parsed.service).to eq("ghcr.io")
      expect(parsed.scope).to eq("repository:tebako-packages/metanorma:pull")

      reordered = challenge.parse('bearer scope="repository:r:pull", realm="https://h/t"')
      expect(reordered.realm).to eq("https://h/t")
      expect(reordered.service).to be_nil
    end

    it "returns nil for a Basic-only challenge and refuses malformed Bearer params by name" do
      expect(challenge.parse('Basic realm="registry"')).to be_nil
      expect(challenge.parse("")).to be_nil
      expect { challenge.parse("Bearer realm=unquoted") }
        .to raise_error(TebakoRelease::Oci::OciTokenChallengeInvalid, /not quoted/)
      expect { challenge.parse('Bearer service="x"') }
        .to raise_error(TebakoRelease::Oci::OciTokenChallengeInvalid, /no realm/)
      expect { challenge.parse('Bearer realm="unterminated') }
        .to raise_error(TebakoRelease::Oci::OciTokenChallengeInvalid, /unterminated/)
    end
  end

  describe "the docker-config credential fallback (spec 38 §6)" do
    def with_docker_config(content)
      Dir.mktmpdir do |dir|
        File.write(File.join(dir, "config.json"), content)
        yield TebakoRelease::Oci::DockerConfig.new(env: { "DOCKER_CONFIG" => dir })
      end
    end

    it "reads static auths[<host>] and normalizes docker's key spellings" do
      auth = Base64.strict_encode64("user:secret")
      doc = JSON.generate({ "auths" => { "https://registry.example/v1/" => { "auth" => auth } } })
      with_docker_config(doc) do |creds|
        cred = creds.credential_for("registry.example")
        expect(cred.user_pass).to eq("user:secret")
        expect(cred.klass).to eq("token:docker-config:registry.example")
        expect(creds.credential_for("other.example")).to be_nil
        expect(creds.realm_credential_for("registry.example").user_pass).to eq("user:secret")
        expect(creds.realm_credential_for("other.example")).to be_nil
      end
    end

    it "refuses credential helpers and credsStore by name" do
      with_docker_config(JSON.generate({ "credHelpers" => { "registry.example" => "ghcr" } })) do |creds|
        expect { creds.credential_for("registry.example") }
          .to raise_error(TebakoRelease::Oci::DockerCredentialHelperUnsupported, /helpers are shell-outs/)
      end
      with_docker_config(JSON.generate({ "credsStore" => "desktop" })) do |creds|
        expect { creds.credential_for("registry.example") }
          .to raise_error(TebakoRelease::Oci::DockerCredentialHelperUnsupported, /'desktop'/)
      end
    end

    it "names a malformed config or malformed auth pair, and treats an absent config as anonymous" do
      with_docker_config("{not json") do |creds|
        expect { creds.credential_for("registry.example") }
          .to raise_error(TebakoRelease::Oci::DockerConfigMalformed, /DockerConfigMalformed/)
      end
      with_docker_config(JSON.generate({ "auths" => { "registry.example" => { "auth" => "!!!" } } })) do |creds|
        expect { creds.credential_for("registry.example") }
          .to raise_error(TebakoRelease::Oci::DockerConfigMalformed, /not valid base64/)
      end
      Dir.mktmpdir do |dir|
        creds = TebakoRelease::Oci::DockerConfig.new(env: { "DOCKER_CONFIG" => dir })
        expect(creds.credential_for("registry.example")).to be_nil
      end
    end
  end
end
