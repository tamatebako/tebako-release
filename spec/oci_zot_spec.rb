# frozen_string_literal: true

# Spec 38 §12's TLS/internal-CA zot acceptance (tagged :oci, excluded by
# default — run with:
#   TEBAKO_OCI_ACCEPTANCE=1 bundle exec rspec spec/oci_zot_spec.rb --tag oci
# ):
# a real pinned zot registry on a loopback port with a server certificate
# signed by a generated CA, trusted through TEBAKO_EXTRA_CA with
# TEBAKO_OCI_LOOPBACK_SCHEME=https. The publisher pushes a distilled
# runtime bundle + shard annotation + signature siblings; the manifest,
# layer digest, shard verbatim equality and signature tags are verified
# over direct HTTPS reads, the runtime bundle card resolves, and
# write-once/tamper/wrong-digest/CA refusals are proven by name.

require "spec_helper"
require "base64"
require "digest"
require "json"
require "net/http"
require "openssl"
require "socket"
require "tmpdir"

# rubocop:disable Metrics/MethodLength, Metrics/AbcSize, Metrics/ParameterLists

ZOT_VERSION = "2.1.21"
ZOT_PINS = {
  "linux-x86_64" => %w[zot-linux-amd64 8751cc0daf739634835a3bd8206e3094c84d552e2c462e4a4baf80f40dd92685],
  "linux-aarch64" => %w[zot-linux-arm64 49e1f948af8e5c6ed5c803bad4508cf7af37be6c15b7fb2840109900b916eb48],
  "darwin-arm64" => %w[zot-darwin-arm64 85c3294952c2abd3095531369e522e75cfb9c01337c3087ae7a0061518c42d0b],
  "darwin-x86_64" => %w[zot-darwin-amd64 0c07b50e7f99df38702b115f6f648aab4072ec7b2ff1d4c343e88c011a1471a2]
}.freeze

RSpec.describe "OCI TLS/internal-CA zot acceptance (spec 38 §8/§12)", :oci do
  let(:model) { TebakoRelease::Oci::Model }

  def platform_key
    os = RUBY_PLATFORM.include?("darwin") ? "darwin" : "linux"
    arch = case RbConfig::CONFIG["host_cpu"]
           when /arm64|aarch64/ then os == "darwin" ? "arm64" : "aarch64"
           else "x86_64"
           end
    "#{os}-#{arch}"
  end

  def sha256_file(path)
    Digest::SHA256.file(path).hexdigest
  end

  def download(url, limit = 6)
    raise "too many redirects" if limit.zero?

    uri = URI.parse(url)
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.open_timeout = 30
    http.read_timeout = 120
    response = http.start { |conn| conn.get(uri.request_uri) }
    case response.code.to_i
    when 301, 302, 303, 307, 308
      download(URI.join(url, response["location"]).to_s, limit - 1)
    when 200
      response.body
    else
      raise "zot download #{url} answered HTTP #{response.code}"
    end
  end

  def fetch_zot(work)
    asset, pinned = ZOT_PINS.fetch(platform_key) do
      skip "no pinned zot binary for #{platform_key}"
    end
    binary = work.join("zot")
    url = "https://github.com/project-zot/zot/releases/download/v#{ZOT_VERSION}/#{asset}"
    binary.binwrite(download(url))
    actual = sha256_file(binary)
    expect(actual).to eq(pinned), "zot sha256 mismatch: got #{actual}, pinned #{pinned}"
    FileUtils.chmod(0o755, binary)
    binary
  end

  def make_cert(subject:, key:, issuer:, issuer_key:, is_ca:)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = OpenSSL::BN.rand(64)
    cert.subject = OpenSSL::X509::Name.parse(subject)
    cert.issuer = issuer ? issuer.subject : cert.subject
    cert.public_key = key.public_key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 86_400
    factory = OpenSSL::X509::ExtensionFactory.new
    factory.subject_certificate = cert
    factory.issuer_certificate = issuer || cert
    if is_ca
      cert.add_extension(factory.create_extension("basicConstraints", "CA:TRUE", true))
      cert.add_extension(factory.create_extension("keyUsage", "keyCertSign,cRLSign", true))
    else
      cert.add_extension(factory.create_extension("basicConstraints", "CA:FALSE", true))
      cert.add_extension(factory.create_extension("keyUsage", "digitalSignature,keyEncipherment", true))
      cert.add_extension(factory.create_extension("extendedKeyUsage", "serverAuth", false))
      cert.add_extension(factory.create_extension("subjectAltName", "IP:127.0.0.1,DNS:localhost", false))
    end
    cert.sign(issuer_key, OpenSSL::Digest.new("SHA256"))
    cert
  end

  def generate_tls(work)
    tls = work.join("tls")
    FileUtils.mkdir_p(tls)
    ca_key = OpenSSL::PKey::RSA.new(2048)
    ca_cert = make_cert(subject: "/CN=tebako-zot-test-ca", key: ca_key, issuer: nil, issuer_key: ca_key, is_ca: true)
    server_key = OpenSSL::PKey::RSA.new(2048)
    server_cert = make_cert(subject: "/CN=127.0.0.1", key: server_key, issuer: ca_cert, issuer_key: ca_key,
                            is_ca: false)
    tls.join("ca.crt").write(ca_cert.to_pem)
    tls.join("server.crt").write(server_cert.to_pem)
    tls.join("server.key").write(server_key.to_pem)
    tls
  end

  def start_zot(work, zot_bin, tls)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    server.close
    storage = work.join("zot-storage")
    config = {
      "distSpecVersion" => "1.1.1",
      "storage" => { "rootDirectory" => storage.to_s },
      "http" => { "address" => "127.0.0.1", "port" => port,
                  "tls" => { "cert" => tls.join("server.crt").to_s,
                             "key" => tls.join("server.key").to_s } },
      "log" => { "level" => "error" }
    }
    config_path = work.join("zot-tls.json")
    config_path.write(JSON.generate(config))
    pid = Process.spawn(zot_bin.to_s, "serve", config_path.to_s, out: File::NULL, err: File::NULL)
    [port, pid]
  end

  def wait_ready(port, ca_path)
    deadline = Time.now + 30
    loop do
      begin
        response = raw_http(port, ca_path, :get, "/v2/")
        return if response.code.to_i == 200
      rescue StandardError
        # zot is still starting up or the socket is not listening yet
      end
      raise "TLS zot never answered GET /v2/ on https://127.0.0.1:#{port}" if Time.now > deadline

      sleep 0.25
    end
  end

  def raw_http(port, ca_path, method, path, headers: {}, body: nil)
    uri = URI.parse("https://127.0.0.1:#{port}#{path}")
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = true
    store = OpenSSL::X509::Store.new
    store.set_default_paths
    store.add_file(ca_path.to_s)
    http.cert_store = store
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    klass = { get: Net::HTTP::Get, put: Net::HTTP::Put, post: Net::HTTP::Post }.fetch(method)
    request = klass.new(uri)
    headers.each { |key, value| request[key] = value }
    request.body = body unless body.nil?
    http.start { |conn| conn.request(request) }
  end

  it "publishes a runtime bundle + signatures over TLS under an internal CA and resolves it" do
    Dir.mktmpdir("tebako-oci-zot-") do |dir|
      work = Pathname.new(dir)
      zot_bin = fetch_zot(work)
      tls = generate_tls(work)
      ca_path = tls.join("ca.crt")
      port, pid = start_zot(work, zot_bin, tls)
      begin
        wait_ready(port, ca_path)

        stem = "tebako-runtime-0.99.0-ruby-3.3.9-macos-arm64"
        exe = work.join(stem)
        exe.binwrite("distilled-runtime-exe-bytes\n")
        image = work.join("#{stem}.tfs")
        image.binwrite("distilled-env-image-bytes\n")
        bundle = TebakoRelease::Bundler.new.build(work, stem, exe: exe, image: image)
        bundle_bytes = bundle.binread
        bundle_sha = Digest::SHA256.hexdigest(bundle_bytes)
        bundle_name = bundle.basename.to_s

        shard_json = "#{JSON.pretty_generate(
          {
            "tebako_version" => "0.99.0",
            "contract_version" => 2,
            "ruby_version" => "3.3.9",
            "platform" => "macos-arm64",
            "filename" => stem,
            "sha256" => sha256_file(exe),
            "size_bytes" => exe.size,
            "bundle" => { "filename" => bundle_name, "sha256" => bundle_sha,
                          "size_bytes" => bundle_bytes.bytesize }
          }
        )}\n"

        empty_docker = work.join("docker-config")
        empty_docker.mkpath
        base_env = {
          "OCI_REPO" => "tfs+oci://127.0.0.1:#{port}/fixtures/runtime",
          "TEBAKO_OCI_LOOPBACK_SCHEME" => "https",
          "TEBAKO_EXTRA_CA" => ca_path.to_s,
          "DOCKER_CONFIG" => empty_docker.to_s,
          "HOME" => work.to_s
        }
        config = TebakoRelease::Config.new(
          repo: "tamatebako/tebako-runtime-ruby", language: "ruby",
          contract_yml: File.join(REPO_ROOT, "spec", "fixtures", "contract.yml"),
          adapter: BundleSpecAdapter.new
        )
        publisher = TebakoRelease::Oci::Publisher.new(config: config, env: base_env)
        expect(publisher.enabled?).to be(true)

        # --- push the runtime bundle artifact ---------------------------
        outcome = publisher.push_runtime_bundle(stem: stem, bundle_filename: bundle_name,
                                                bundle_bytes: bundle_bytes, shard_json: shard_json)
        expect(outcome.skipped).to be(false)
        expect(outcome.tag).to eq(stem)
        expect(outcome.layer_digest).to eq("sha256:#{bundle_sha}")

        # --- direct HTTPS manifest assertions ---------------------------
        manifest_response = raw_http(port, ca_path, :get, "/v2/fixtures/runtime/manifests/#{stem}",
                                     headers: { "Accept" => model::MANIFEST_MT })
        expect(manifest_response.code.to_i).to eq(200)
        manifest_body = manifest_response.body
        manifest_sha = Digest::SHA256.hexdigest(manifest_body)
        expect(manifest_response["Docker-Content-Digest"]).to eq("sha256:#{manifest_sha}")
        manifest = JSON.parse(manifest_body)
        expect(manifest["artifactType"]).to eq("application/vnd.tebako.runtime-bundle.v1")
        expect(manifest["config"]).to eq("mediaType" => model::EMPTY_CONFIG_MT,
                                         "digest" => model::EMPTY_CONFIG_DIGEST, "size" => 2)
        expect(manifest["layers"].length).to eq(1)
        expect(manifest["layers"][0]["mediaType"]).to eq("application/vnd.tebako.runtime-bundle.v1+tar.gz")
        expect(manifest["layers"][0]["digest"]).to eq("sha256:#{bundle_sha}")
        expect(manifest["layers"][0]["size"]).to eq(bundle_bytes.bytesize)
        expect(manifest["annotations"]["org.opencontainers.image.title"]).to eq(bundle_name)
        expect(manifest["annotations"]["org.tebako.runtime.shard"]).to eq(shard_json)
        expect(manifest["annotations"]["org.tebako.name"]).to eq("tebako-runtime-ruby")
        expect(manifest["annotations"]["org.tebako.version"]).to eq("0.99.0")
        expect(manifest["annotations"]["org.tebako.kind"]).to eq("runtime")
        expect(manifest["annotations"]["org.tebako.triplet"]).to eq("aarch64-macos")
        puts "zot acceptance: tag=#{stem} layer=sha256:#{bundle_sha} manifest=sha256:#{manifest_sha} " \
             "sig_tags=sha256-#{bundle_sha}.asc,sha256-#{bundle_sha}.pqc.asc"

        # --- resolving the runtime-bundle card --------------------------
        client = TebakoRelease::Oci::Client.new(
          env: base_env
        )
        repo = TebakoRelease::Oci::Repo.parse(base_env.fetch("OCI_REPO"), env: base_env)
        card = client.resolve_runtime_bundle(repo: repo, tag: stem)
        expect(card.shard).to eq(shard_json)
        expect(card.layer_digest).to eq("sha256:#{bundle_sha}")
        expect(card.layer_sha256).to eq(bundle_sha)
        expect(card.layer_size).to eq(bundle_bytes.bytesize)
        expect(card.manifest_digest).to eq(manifest_sha)
        expect(card.origin).to eq("tfs+oci://127.0.0.1:#{port}/fixtures/runtime@sha256:#{manifest_sha}")
        fetched = client.fetch_blob_verified(repo: repo, layer: { digest: "sha256:#{bundle_sha}" })
        expect(fetched.bytesize).to eq(bundle_bytes.bytesize)
        expect(Digest::SHA256.hexdigest(fetched)).to eq(bundle_sha)

        # --- signature siblings -----------------------------------------
        keyid = "0123456789abcdef"
        classical_asc = "-----BEGIN PGP SIGNATURE-----\nclassical-arm\n-----END PGP SIGNATURE-----\n"
        pqc_asc = "-----BEGIN PGP SIGNATURE-----\npqc-arm\n-----END PGP SIGNATURE-----\n"
        classical_outcome = publisher.push_signature(
          bundle_filename: bundle_name, signed_blob_hex: bundle_sha,
          asc_title: "#{bundle_name}.asc", asc_bytes: classical_asc, keyid: keyid
        )
        pqc_outcome = publisher.push_signature(
          bundle_filename: bundle_name, signed_blob_hex: bundle_sha,
          asc_title: "#{bundle_name}.pqc.asc", asc_bytes: pqc_asc, keyid: keyid, pqc: true
        )
        expect(classical_outcome.tag).to eq("sha256-#{bundle_sha}.asc")
        expect(pqc_outcome.tag).to eq("sha256-#{bundle_sha}.pqc.asc")

        [["sha256-#{bundle_sha}.asc", classical_asc, "#{bundle_name}.asc"],
         ["sha256-#{bundle_sha}.pqc.asc", pqc_asc, "#{bundle_name}.pqc.asc"]].each do |tag, asc_bytes, title|
          response = raw_http(port, ca_path, :get, "/v2/fixtures/runtime/manifests/#{tag}",
                              headers: { "Accept" => model::MANIFEST_MT })
          expect(response.code.to_i).to eq(200)
          sig_manifest = JSON.parse(response.body)
          expect(sig_manifest["artifactType"]).to eq("application/vnd.tebako.signature.v1")
          expect(sig_manifest["layers"][0]["mediaType"]).to eq("application/vnd.tebako.signature.v1+asc")
          expect(sig_manifest["layers"][0]["digest"]).to eq("sha256:#{Digest::SHA256.hexdigest(asc_bytes)}")
          expect(sig_manifest["annotations"]["org.opencontainers.image.title"]).to eq(title)
          expect(sig_manifest["annotations"]["org.tebako.signature.subject"]).to eq("sha256:#{bundle_sha}")
          expect(sig_manifest["annotations"]["org.tebako.signature.keyid"]).to eq(keyid)
          blob = raw_http(port, ca_path, :get,
                          "/v2/fixtures/runtime/blobs/sha256:#{Digest::SHA256.hexdigest(asc_bytes)}")
          expect(blob.body).to eq(asc_bytes)
        end

        # --- idempotent re-publish is the skip --------------------------
        again = publisher.push_runtime_bundle(stem: stem, bundle_filename: bundle_name,
                                              bundle_bytes: bundle_bytes, shard_json: shard_json)
        expect(again.skipped).to be(true)
        expect(again.manifest_digest).to eq(manifest_sha)
        expect(publisher.push_signature(bundle_filename: bundle_name, signed_blob_hex: bundle_sha,
                                        asc_title: "#{bundle_name}.asc", asc_bytes: classical_asc,
                                        keyid: keyid).skipped).to be(true)

        # --- write-once conflict: different bytes at the same tag -------
        altered_shard = "#{JSON.pretty_generate(JSON.parse(shard_json).merge("abi" => "arm64-darwin-23"))}\n"
        expect do
          publisher.push_runtime_bundle(stem: stem, bundle_filename: bundle_name,
                                        bundle_bytes: bundle_bytes, shard_json: altered_shard)
        end.to raise_error(TebakoRelease::Oci::OciTagConflict) { |err|
          expect(err.message).to include("OciTagConflict")
          expect(err.message).to include(stem)
          expect(err.message).to include("sha256:#{manifest_sha}")
        }
        unchanged = raw_http(port, ca_path, :get, "/v2/fixtures/runtime/manifests/#{stem}")
        expect(Digest::SHA256.hexdigest(unchanged.body)).to eq(manifest_sha)

        # --- tamper refusal by name: a manifest with the shard torn out -
        tampered_tag = "#{stem}-tampered"
        tampered_doc = JSON.parse(manifest_body)
        tampered_doc["annotations"].delete("org.tebako.runtime.shard")
        put_tampered = raw_http(port, ca_path, :put, "/v2/fixtures/runtime/manifests/#{tampered_tag}",
                                headers: { "Content-Type" => model::MANIFEST_MT },
                                body: JSON.generate(tampered_doc))
        expect([200, 201]).to include(put_tampered.code.to_i)
        expect { client.resolve_runtime_bundle(repo: repo, tag: tampered_tag) }
          .to raise_error(TebakoRelease::Oci::OciArtifactMalformed, /runtime\.shard/)

        # --- wrong-digest refusal by name: shard pin disagrees with layer
        wrong_pin_shard = "#{JSON.pretty_generate(
          JSON.parse(shard_json).merge("bundle" => JSON.parse(shard_json)["bundle"].merge("sha256" => "0" * 64))
        )}\n"
        wrong_tag = "#{stem}-wrong-pin"
        client.push_artifact(
          repo: repo, tag: wrong_tag, artifact_class: :runtime_bundle,
          annotations: { title: bundle_name, runtime_shard: wrong_pin_shard,
                         name: "tebako-runtime-ruby", version: "0.99.0", kind: "runtime",
                         triplet: "aarch64-macos" },
          bytes: bundle_bytes
        )
        expect { client.resolve_runtime_bundle(repo: repo, tag: wrong_tag) }
          .to raise_error(TebakoRelease::Oci::Sha256Mismatch, /shard's bundle pin/)

        # --- TLS trust refusal: no CA → named transport failure --------
        no_ca_env = base_env.except("TEBAKO_EXTRA_CA")
        no_ca_publisher = TebakoRelease::Oci::Publisher.new(config: config, env: no_ca_env)
        expect do
          no_ca_publisher.push_runtime_bundle(stem: "#{stem}-no-ca", bundle_filename: bundle_name,
                                              bundle_bytes: bundle_bytes, shard_json: shard_json)
        end.to raise_error(TebakoRelease::Oci::TransportError, /OciTransport/)

        # --- malformed loopback scheme override is named ---------------
        bad_scheme = TebakoRelease::Oci::Publisher.new(
          config: config, env: base_env.merge("TEBAKO_OCI_LOOPBACK_SCHEME" => "ftp")
        )
        expect do
          bad_scheme.push_runtime_bundle(stem: "#{stem}-bad-scheme", bundle_filename: bundle_name,
                                         bundle_bytes: bundle_bytes, shard_json: shard_json)
        end.to raise_error(TebakoRelease::Oci::OciLoopbackSchemeInvalid, /OciLoopbackSchemeInvalid/)
      ensure
        if pid
          begin
            Process.kill("TERM", pid)
          rescue StandardError
            nil
          end
          begin
            Process.wait(pid)
          rescue StandardError
            nil
          end
        end
      end
    end
  end
end

# rubocop:enable Metrics/MethodLength, Metrics/AbcSize, Metrics/ParameterLists
