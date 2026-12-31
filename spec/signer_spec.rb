# frozen_string_literal: true

require "spec_helper"
require "base64"
require "digest"
require "json"
require "pathname"
require "time"
require "tmpdir"

# Recording stand-ins in the release_manager_spec idiom: the signer
# accepts any client/executor object, and every publish interaction
# becomes observable through the fakes' public collections.
SignSpecAsset = Struct.new(:id, :name, :digest, :updated_at, :url)
SignSpecRelease = Struct.new(:url, :tag_name, :draft)

# The Octokit stand-in: release listings per release URL, uploads and
# deletes recorded AND reflected in the listing (an uploaded .asc joins
# the assets with the digest of its bytes, so the convergence poll sees
# exactly what the real edge would). Transient/quota failures are
# scriptable per call (fail_next), and a delete can be made to lag the
# single-asset read path by delete_propagation polls — the 0.16.32 smoke
# night's authoritative-store lag (tebako-release#12).
class FakeSignClient
  TOOL_REPO = "tamatebako/tebako"

  attr_reader :uploads, :deletes, :tags, :attempts
  attr_accessor :delete_propagation

  def initialize(release:, assets:, tool_release:, tool_assets:, # rubocop:disable Metrics/MethodLength
                 older_tool_releases: [])
    @release = release
    @assets = assets
    @tool_release = tool_release
    @tool_assets = tool_assets
    # [{ release:, assets: }] — the releases below `tool_release`, newest first.
    @older_tool_releases = older_tool_releases
    @uploads = []
    @deletes = []
    @tags = []
    @delete_propagation = 0
    @pending_deletes = {}
    @attempts = Hash.new(0)
    @failures = Hash.new { |hash, key| hash[key] = [] }
  end

  def fail_next(call, error)
    @failures[call] << error
  end

  def attempt(call)
    @attempts[call] += 1
    raise @failures[call].shift unless @failures[call].empty?
  end

  def release_for_tag(repo, tag)
    return tool_release_for_tag(tag) if repo == TOOL_REPO

    attempt(:release_for_tag)
    @tags << tag
    @release
  end

  # A pinned signer's release lookup (TEBAKO_SIGNER_VERSION): the tool
  # repo answers from the same tool-release table the walk reads.
  def tool_release_for_tag(tag)
    attempt(:tool_release_for_tag)
    return @tool_release if @tool_release.tag_name == tag

    entry = @older_tool_releases.find { |candidate| candidate[:release].tag_name == tag }
    return entry[:release] if entry

    raise Octokit::NotFound
  end

  def latest_release(_repo)
    attempt(:latest_release)
    @tool_release
  end

  def releases(_repo, per_page: 8)
    attempt(:releases)
    ([@tool_release] + @older_tool_releases.map { |entry| entry[:release] }).take(per_page)
  end

  def release_assets(url)
    attempt(:release_assets)
    return @assets if url == @release.url

    older = @older_tool_releases.find { |entry| entry[:release].url == url }

    older ? older[:assets] : @tool_assets
  end

  # The single-asset existence/digest read the convergence poll rides.
  # A freshly deleted asset keeps answering for delete_propagation polls
  # (the delete has not propagated to the authoritative store), then 404s.
  def release_asset(url)
    attempt(:release_asset)
    tick_pending_deletes
    asset = @assets.find { |candidate| candidate.url == url } || @pending_deletes[url]&.first
    raise Octokit::NotFound unless asset

    asset
  end

  def delete_release_asset(id)
    attempt(:delete)
    @deletes << id
    asset = @assets.find { |candidate| candidate.id == id }
    @assets.delete(asset)
    @pending_deletes[asset.url] = [asset, delete_propagation] if asset && delete_propagation.positive?
  end

  def upload_asset(_url, path, content_type:, name:) # rubocop:disable Metrics/MethodLength
    attempt(:upload)
    # A same-name upload while the deleted predecessor still answers the
    # single-asset read 422s, exactly like the real API.
    if @assets.any? { |asset| asset.name == name } || @pending_deletes.key?("u/#{name}")
      raise Octokit::UnprocessableEntity.new(status: 422,
                                             body: "Validation Failed: the asset name already_exists",
                                             response_headers: {})
    end

    @uploads << { name: name, content_type: content_type }
    asset = SignSpecAsset.new(@assets.map(&:id).max + 1, name,
                              "sha256:#{Digest::SHA256.file(path).hexdigest}",
                              Time.now, "u/#{name}")
    @assets << asset
    asset
  end

  private

  def tick_pending_deletes
    @pending_deletes.each_value { |pending| pending[1] -= 1 }
    @pending_deletes.delete_if { |_url, (_asset, ttl)| ttl.negative? }
  end
end

# The command seam stand-in: `gh release download` materializes the
# requested patterns as canned bytes ("BYTES-<name>" — the specs' asset
# digests are computed over exactly these bytes, so the digest-verified
# signing path can pass honestly); `tebako-pkg sign` writes the .asc the
# way the real tool does; `tebako-pkg verify` succeeds. `unserved:` maps a
# pattern to the number of "no assets to download" failures it raises
# before serving — the young-release-object lag, exactly as gh words it;
# `unfound:` does the same for "release not found" — the fresh release
# object not yet visible on gh's read path (tebako-release#13).
class FakeSignExecutor
  attr_reader :calls

  def initialize(tool_sha_ok: true, unserved: {}, unfound: {}, pqc_served: true, old_tool: false, # rubocop:disable Metrics/ParameterLists, Metrics/MethodLength
                 pqc_target_missing: false, keyless_pqc: false, keyless_output: "", sign_error: nil,
                 probe_fail_versions: [], probe_silent_versions: [])
    @calls = []
    @probe_fail_versions = probe_fail_versions
    @probe_silent_versions = probe_silent_versions
    @pqc_served = pqc_served
    @pqc_target_missing = pqc_target_missing
    @old_tool = old_tool
    @keyless_pqc = keyless_pqc
    @keyless_output = keyless_output
    @sign_error = sign_error
    @tool_sha_ok = tool_sha_ok
    @unserved = unserved
    @unfound = unfound
  end

  def run(*argv, chdir: ".")
    @calls << [argv, chdir]
    if argv[0] == "gh"
      lag_or_materialize(argv)
      ""
    elsif argv[1] == "sign"
      fake_sign(argv, chdir)
    else
      ""
    end
  end

  # `tebako-pkg sign` writes the .asc the way the real tool does; the pqc
  # arm appears exactly when the pass passes --pqc-key-file and the fake
  # tool "can serve it" (`pqc_served:` false models a windows build;
  # `old_tool:` a tebako-pkg that predates the flag, word for word). A
  # keyless sign writes the arms the authority policy granted
  # (`keyless_pqc:`) and returns the CLI's identity/attestation summary.
  def fake_sign(argv, chdir) # rubocop:disable Metrics/AbcSize, Metrics/MethodLength, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity
    raise @sign_error if @sign_error

    return fake_probe_failure(argv) if signer_probe?(argv, @probe_fail_versions)
    return "" if signer_probe?(argv, @probe_silent_versions)

    name = argv.last
    if argv.include?("--pqc-key-file") && @old_tool
      raise TebakoRelease::Signer::SigningGateError,
            "NAMED FAILURE: tebako-pkg exited 1: Error: sign failed: unknown option: --pqc-key-file"
    end
    File.write(File.join(chdir, "#{name}.asc"), "ASC-#{name}")
    if argv.include?("--keyless")
      File.write(File.join(chdir, "#{name}.pqc.asc"), "PQC-#{name}") if @keyless_pqc
      return @keyless_output
    end
    return "" unless argv.include?("--pqc-key-file") && @pqc_served
    return "" if @pqc_target_missing && name != "probe.bin"

    File.write(File.join(chdir, "#{name}.pqc.asc"), "PQC-#{name}")
    ""
  end

  # The signer probe of a tebako-pkg built from a failing version: the
  # v2.8.112 wording, word for word (the release key is subkeys-only; the
  # tool refused it as passphrase-missing).
  def fake_probe_failure(argv)
    raise TebakoRelease::Signer::SigningGateError,
          "NAMED FAILURE: `#{argv.join(" ")}` exited 1: Error: sign failed: " \
          "passphrase-missing: the signing key is passphrase-protected"
  end

  def signer_probe?(argv, versions)
    argv.last == "probe.txt" && versions.any? { |version| argv[0].include?(version) }
  end

  def sign_calls
    @calls.select { |argv, _| argv[1] == "sign" }.map { |argv, _| argv.last }
  end

  def download_patterns
    @calls.select { |argv, _| argv[0] == "gh" }.flat_map { |argv, _| patterns_from(argv) }
  end

  private

  def patterns_from(argv)
    argv.each_with_index.with_object([]) { |(arg, i), acc| acc << argv[i + 1] if arg == "--pattern" }
  end

  # A lagging pattern raises the real gh wording until its budget is spent,
  # then serves — the signer's re-ask loop is what's under test. `unfound`
  # is the same lag one hop earlier: the fresh release object itself is not
  # on gh's read path yet, so EVERY pattern on it answers "release not found".
  def lag_or_materialize(argv) # rubocop:disable Metrics/MethodLength
    patterns = patterns_from(argv)
    lagging = patterns.find { |name| @unserved[name].to_i.positive? }
    if lagging
      @unserved[lagging] -= 1
      raise TebakoRelease::Signer::SigningGateError,
            "NAMED FAILURE: `gh release download vX --pattern #{lagging} --clobber` exited 1: no assets to download"
    end
    unfound = patterns.find { |name| @unfound[name].to_i.positive? }
    if unfound
      @unfound[unfound] -= 1
      raise TebakoRelease::Signer::SigningGateError,
            "NAMED FAILURE: `gh release download vX --pattern #{unfound} --clobber` exited 1: release not found"
    end
    materialize_download(argv)
  end

  def materialize_download(argv) # rubocop:disable Metrics/AbcSize
    dir = argv[argv.index("--dir") + 1]
    patterns = patterns_from(argv)
    patterns.each { |name| File.write(File.join(dir, name), "BYTES-#{name}") }
    sidecar = patterns.find { |name| name.end_with?(".sha256") }
    tool = patterns.find { |name| !name.end_with?(".sha256") }
    return unless sidecar && tool

    sha = @tool_sha_ok ? Digest::SHA256.file(File.join(dir, tool)).hexdigest : "0" * 64
    File.write(File.join(dir, sidecar), "#{sha}  #{tool}\n")
  end
end

RSpec.describe TebakoRelease::Signer do
  let(:version) { "9.9.9" }
  let(:release) { SignSpecRelease.new("https://api.test/releases/1", "v#{version}") }
  let(:tool_release) { SignSpecRelease.new("https://api.test/releases/2", "v2.5.0") }
  let(:tool_assets) do
    [SignSpecAsset.new(901, "tebako-pkg-2.5.0-linux-gnu-x86_64", nil, Time.utc(2026, 9, 1), "u/t"),
     SignSpecAsset.new(902, "tebako-pkg-2.5.0-linux-gnu-x86_64.sha256", nil, Time.utc(2026, 9, 1), "u/t.sha")]
  end
  let(:enabled_env) do
    { "TEBAKO_RELEASE_SIGNING_ENABLED" => "true",
      "TEBAKO_RELEASE_SIGNING_KEY" => Base64.strict_encode64("SIGNING-KEY-BYTES"),
      "TEBAKO_PKG_HOST_ID" => "linux-gnu-x86_64",
      "TEBAKO_VERSION" => version }
  end

  # The listing's digest of the canned bytes the fake download serves —
  # the digest the signer's provenance check compares against.
  def asset(id, name, updated_at)
    SignSpecAsset.new(id, name, "sha256:#{Digest::SHA256.hexdigest("BYTES-#{name}")}", updated_at, "u/#{name}")
  end

  # The values a flag carries across the recorded sign calls.
  def flag_values(sign_calls, flag)
    sign_calls.filter_map do |argv, _|
      index = argv.index(flag)
      argv[index + 1] if index
    end
  end

  def signer_for(assets, env: enabled_env, executor: FakeSignExecutor.new, pqc_served: nil, old_tool: false)
    executor = FakeSignExecutor.new(pqc_served: pqc_served) unless pqc_served.nil?
    executor = FakeSignExecutor.new(old_tool: true) if old_tool
    client = FakeSignClient.new(release: release, assets: assets,
                                tool_release: tool_release, tool_assets: tool_assets)
    [TebakoRelease::Signer.new(client: client, executor: executor, env: env), client, executor]
  end

  # A quota-shaped 403, the way Octokit 7 raises it (the rate-limit body
  # wording maps to TooManyRequests); headers carry the window's advice.
  def too_many_requests(headers = {})
    Octokit::TooManyRequests.new(status: 403, body: "API rate limit exceeded", response_headers: headers)
  end

  it "is a quiet no-op when the gate is disarmed (unsigned stays first-class)" do
    client = FakeSignClient.new(release: release, assets: [], tool_release: tool_release, tool_assets: [])
    executor = FakeSignExecutor.new
    signer = TebakoRelease::Signer.new(client: client, executor: executor,
                                       env: { "TEBAKO_VERSION" => version })
    expect(signer.sign_release).to eq(:disarmed)
    expect(executor.calls).to be_empty
    expect(client.uploads).to be_empty
  end

  it "fails fast and named when armed without the key secret" do
    signer, = signer_for([], env: { "TEBAKO_RELEASE_SIGNING_ENABLED" => "true",
                                    "TEBAKO_RELEASE_SIGNING_KEY" => "",
                                    "TEBAKO_VERSION" => version })
    expect { signer.sign_release }
      .to raise_error(TebakoRelease::Signer::SigningGateError, /TEBAKO_RELEASE_SIGNING_KEY secret is not set/)
  end

  it "targets TEBAKO_RELEASE_TAG when set (the line-shard override)" do
    signer, client, = signer_for([], env: enabled_env.merge("TEBAKO_RELEASE_TAG" => "v#{version}-ruby9.9"))
    signer.sign_release
    expect(client.tags).to eq(["v#{version}-ruby9.9"])
  end

  it "fails named when the key secret is not valid base64 (the decode is real)" do
    signer, = signer_for([], env: enabled_env.merge("TEBAKO_RELEASE_SIGNING_KEY" => "!!! not base64 !!!"))
    expect { signer.sign_release }
      .to raise_error(TebakoRelease::Signer::SigningGateError, /not valid base64/)
  end

  it "targets every served name except the .asc files themselves (spec 09 §5's no-fold rule)" do
    signer, = signer_for([])
    names = ["tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64",
             "tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64.tfs",
             "tebako-runtime-9.9.9-3.3.12-windows-ucrt64.exe",
             "tebako-runtime-9.9.9-3.3.12-windows-ucrt64.dll",
             "tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64.sha256",
             "tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64.manifest.json",
             "tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64.contract.yaml",
             "tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64.asc"]
    expect(signer.signature_targets(names)).to eq(
      ["tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64",
       "tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64.contract.yaml",
       "tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64.manifest.json",
       "tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64.sha256",
       "tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64.tfs",
       "tebako-runtime-9.9.9-3.3.12-windows-ucrt64.dll",
       "tebako-runtime-9.9.9-3.3.12-windows-ucrt64.exe"]
    )
  end

  # Pagination-shift duplicate: the listing is fetched while concurrent
  # legs upload; one asset can appear on two pages. The pass must sign it
  # once — a second signature (fresh creation time) would try to replace
  # the first .asc and hit the delete/upload 422 wedge.
  it "signs a target repeated by a paginated listing once" do
    signer, client, executor = signer_for([])
    stem = "tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64"
    expect(signer.signature_targets([stem, stem, "#{stem}.tfs", "#{stem}.tfs"])).to eq(
      [stem, "#{stem}.tfs"]
    )
    expect(executor.sign_calls).to eq([])
    expect(client.uploads).to eq([])
  end

  it "scopes the targets to SIGN_ONLY_STEMS (the in-leg case), comma- or space-separated" do
    stem = "tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64"
    other = "tebako-runtime-9.9.9-4.0.6-macos-arm64"
    signer, = signer_for([], env: enabled_env.merge("SIGN_ONLY_STEMS" => "#{stem}, #{other}"))
    names = [stem, "#{stem}.tfs", "#{stem}.sha256", "#{stem}.manifest.json",
             "#{stem}.contract.yaml", "#{stem}.asc",
             other, "#{other}.tfs", "#{other}.manifest.json",
             # A stem-sharing prefix that is NOT the stem: never swallowed.
             "tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64-musl",
             "tebako-runtime-9.9.9-3.4.10-linux-gnu-x86_64"]
    expect(signer.signature_targets(names)).to eq(
      [stem, "#{stem}.contract.yaml", "#{stem}.manifest.json", "#{stem}.sha256", "#{stem}.tfs",
       other, "#{other}.manifest.json", "#{other}.tfs"]
    )
  end

  # tebako-runtime-ruby#389: the SBOM documents ride under their
  # package's stem (`<served-exe-name>.cdx.json`, `<image>.cdx.json`), so
  # the in-leg sign pass covers them — the every-served-name rule (spec
  # 09 §5) with no signer change.
  it "targets the SBOM documents under their package's stem" do
    stem = "tebako-runtime-9.9.9-3.3.12-linux-gnu-x86_64"
    windows = "tebako-runtime-9.9.9-3.3.12-windows-ucrt64"
    signer, = signer_for([], env: enabled_env.merge("SIGN_ONLY_STEMS" => "#{stem}, #{windows}"))
    names = [stem, "#{stem}.cdx.json", "#{stem}.tfs", "#{stem}.tfs.cdx.json",
             "#{stem}.cdx.json.asc",
             "#{windows}.exe", "#{windows}.exe.cdx.json",
             # Another package's SBOM: outside this leg's stems.
             "tebako-runtime-9.9.9-4.0.6-macos-arm64.cdx.json"]
    expect(signer.signature_targets(names)).to eq(
      [stem, "#{stem}.cdx.json", "#{stem}.tfs", "#{stem}.tfs.cdx.json",
       "#{windows}.exe", "#{windows}.exe.cdx.json"]
    )
  end

  it "re-signs only assets whose .asc is absent or older than the asset" do
    old = Time.utc(2026, 9, 1)
    new = Time.utc(2026, 9, 9)
    assets = [asset(1, "fresh", new), asset(2, "fresh.asc", new), # converged
              asset(3, "stale", new), asset(4, "stale.asc", old), # re-sign
              asset(5, "unsigned", new)]                          # sign
    signer, = signer_for(assets)
    stale = signer.stale_targets(%w[fresh stale unsigned], assets)
    expect(stale).to contain_exactly("stale", "unsigned")
  end

  describe "the oidc (keyless) signing mode (spec 09 §11)" do
    let(:new) { Time.utc(2026, 9, 9) }
    let(:oidc_env) do
      { "TEBAKO_RELEASE_SIGNING_ENABLED" => "true",
        "TEBAKO_RELEASE_SIGNING_MODE" => "oidc",
        "TEBAKO_SIGNING_AUTHORITY" => "https://authority.test",
        "TEBAKO_SIGNING_AUDIENCE" => "tebako-release",
        "TEBAKO_PKG_HOST_ID" => "linux-gnu-x86_64",
        "TEBAKO_VERSION" => version }
    end

    def sign_call_for(executor, name)
      executor.calls.find { |argv, _| argv[1] == "sign" && argv.last == name }
    end

    it "signs keylessly with the authority and audience flags, verifies, and converges" do
      stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
      assets = [asset(1, "pkg-a", new), asset(2, "pkg-b", new), asset(3, "pkg-b.asc", Time.utc(2026, 9, 1))]
      signer, client, executor = signer_for(assets, env: oidc_env)
      allow(signer).to receive(:sleep)

      expect(signer.sign_release).to eq(:signed)

      argv, = sign_call_for(executor, "pkg-a")
      expect(argv[1..]).to eq(["sign", "--keyless", "--authority", "https://authority.test",
                               "--audience", "tebako-release", "--no-sums", "pkg-a"])
      # No key material is materialized or passed, and no arm probe runs.
      expect(executor.calls.none? { |call, _| call.include?("--key-file") || call.include?("--pqc-key-file") })
        .to be(true)
      expect(executor.sign_calls).to contain_exactly("pkg-a", "pkg-b")
      # The unchanged verify step runs after each sign; the .asc converges.
      expect(executor.calls.any? { |call, _| call[1..] == %w[verify pkg-a] }).to be(true)
      expect(client.uploads.map { |u| u[:name] }).to contain_exactly("pkg-a.asc", "pkg-b.asc")
      expect(client.deletes).to contain_exactly(3)
    end

    it "requires TEBAKO_SIGNING_AUTHORITY" do
      signer, = signer_for([], env: oidc_env.except("TEBAKO_SIGNING_AUTHORITY"))
      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError, /requires TEBAKO_SIGNING_AUTHORITY/)
    end

    it "requires TEBAKO_SIGNING_AUDIENCE" do
      signer, = signer_for([], env: oidc_env.except("TEBAKO_SIGNING_AUDIENCE"))
      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError, /requires TEBAKO_SIGNING_AUDIENCE/)
    end

    it "names both missing settings when neither authority nor audience is set" do
      signer, = signer_for([], env: oidc_env.except("TEBAKO_SIGNING_AUTHORITY", "TEBAKO_SIGNING_AUDIENCE"))
      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError,
                        /requires TEBAKO_SIGNING_AUTHORITY and TEBAKO_SIGNING_AUDIENCE/)
    end

    it "fails closed when TEBAKO_RELEASE_SIGNING_KEY is present in oidc mode" do
      env = oidc_env.merge("TEBAKO_RELEASE_SIGNING_KEY" => Base64.strict_encode64("SIGNING-KEY-BYTES"))
      signer, = signer_for([], env: env)
      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError,
                        /carries no key material.*TEBAKO_RELEASE_SIGNING_KEY/)
    end

    it "fails closed when TEBAKO_PQC_RELEASE_SIGNING_KEY is present in oidc mode" do
      env = oidc_env.merge("TEBAKO_PQC_RELEASE_SIGNING_KEY" => Base64.strict_encode64("PQC-KEY-BYTES"))
      signer, = signer_for([], env: env)
      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError,
                        /carries no key material.*TEBAKO_PQC_RELEASE_SIGNING_KEY/)
    end

    it "fails named on an unknown signing mode, never guessing" do
      signer, = signer_for([], env: enabled_env.merge("TEBAKO_RELEASE_SIGNING_MODE" => "sigstore"))
      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError,
                        /TEBAKO_RELEASE_SIGNING_MODE="sigstore" is not a signing mode/)
    end

    it "keeps the explicit key-file mode on the existing --key-file path" do
      stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
      assets = [asset(1, "pkg-a", new)]
      signer, client, executor = signer_for(assets, env: enabled_env.merge("TEBAKO_RELEASE_SIGNING_MODE" => "key-file"))
      allow(signer).to receive(:sleep)

      expect(signer.sign_release).to eq(:signed)

      argv, = sign_call_for(executor, "pkg-a")
      expect(argv).to include("--key-file")
      expect(argv).not_to include("--keyless")
      expect(client.uploads.map { |u| u[:name] }).to contain_exactly("pkg-a.asc")
    end

    it "converges both arms when the authority policy grants classical and pqc" do
      stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
      assets = [asset(1, "pkg-a", new)]
      executor = FakeSignExecutor.new(keyless_pqc: true)
      signer, client, = signer_for(assets, env: oidc_env, executor: executor)
      allow(signer).to receive(:sleep)

      expect(signer.sign_release).to eq(:signed)

      expect(client.uploads.map { |u| u[:name] }).to contain_exactly("pkg-a.asc", "pkg-a.pqc.asc")
    end

    it "prints the CLI identity/attestation summary and journals the keyless rows" do
      stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
      assets = [asset(1, "pkg-a", new)]
      identity = "signed 1 artifact(s) with key 0123456789abcdef\n" \
                 "identity: repository=tamatebako/tebako-runtime-ruby repository_id=1234 " \
                 "workflow_ref=tamatebako/tebako-runtime-ruby/.github/workflows/publish.yml@refs/tags/v9.9.9"
      executor = FakeSignExecutor.new(keyless_output: identity)
      signer, = signer_for(assets, env: oidc_env, executor: executor)
      allow(signer).to receive(:sleep)

      fragments = ["event=signing-mode mode=oidc",
                   "authority=https://authority.test audience=tebako-release",
                   "identity: repository=tamatebako/tebako-runtime-ruby",
                   "event=keyless-sign"]
      pattern = Regexp.new(fragments.map { |fragment| Regexp.escape(fragment) }.join(".*"), Regexp::MULTILINE)
      expect { signer.sign_release }.to output(pattern).to_stdout
    end

    it "propagates the CLI's named refusal unchanged" do
      stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
      assets = [asset(1, "pkg-a", new)]
      refusal = TebakoRelease::Signer::SigningGateError.new(
        "NAMED FAILURE: tebako-pkg exited 1: identity-not-authorized"
      )
      executor = FakeSignExecutor.new(sign_error: refusal)
      signer, client, = signer_for(assets, env: oidc_env, executor: executor)
      allow(signer).to receive(:sleep)

      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError, /identity-not-authorized/)
      expect(client.uploads).to be_empty
    end
  end

  it "signs every stale target, verifies it, and converges each .asc onto the release" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    old = Time.utc(2026, 9, 1)
    new = Time.utc(2026, 9, 9)
    assets = [asset(1, "pkg-a", new), asset(2, "pkg-a.asc", new),
              asset(3, "pkg-b", new), asset(4, "pkg-b.asc", old),
              asset(5, "pkg-b.sha256", new), asset(6, "pkg-b.manifest.json", new)]
    signer, client, executor = signer_for(assets)
    # The deleted stale .asc pays the name-release grace — stub the clock.
    allow(signer).to receive(:sleep)

    expect(signer.sign_release).to eq(:signed)

    # pkg-a was already converged — never re-signed, never re-uploaded.
    expect(executor.sign_calls).to contain_exactly("probe.txt", "pkg-b", "pkg-b.sha256", "pkg-b.manifest.json")
    expect(client.uploads.map { |u| u[:name] })
      .to contain_exactly("pkg-b.asc", "pkg-b.sha256.asc", "pkg-b.manifest.json.asc")
    # The stale .asc was deleted before the replacement landed.
    expect(client.deletes).to contain_exactly(4)
    # Every upload is the plain-text detached signature shape.
    expect(client.uploads.map { |u| u[:content_type] }.uniq).to eq(["text/plain"])
  end

  describe "the signing tool's release" do
    let(:new) { Time.utc(2026, 9, 9) }
    let(:half_published) { SignSpecRelease.new("https://api.test/releases/9", "v2.8.102") }
    let(:complete) { SignSpecRelease.new("https://api.test/releases/8", "v2.8.100") }
    let(:draft) { SignSpecRelease.new("https://api.test/releases/7", "v2.8.103", true) }
    let(:named_miss) do
      "no tebako-pkg linux-gnu-x86_64 asset (+ .sha256) on any of the latest 2 " \
        "tamatebako/tebako release(s) (v2.8.102, v2.8.100)"
    end

    def sign_with(tool_release:, tool_assets:, older:)
      stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
      client = FakeSignClient.new(release: release, assets: [asset(1, "pkg-a", new)],
                                  tool_release: tool_release, tool_assets: tool_assets,
                                  older_tool_releases: older)
      executor = FakeSignExecutor.new
      signer = TebakoRelease::Signer.new(client: client, executor: executor, env: enabled_env)
      allow(signer).to receive(:sleep)
      [signer, client, executor]
    end

    # The release tags the pass downloaded a tebako-pkg FROM — the pass
    # also downloads served bytes with --pattern, and those are not the tool.
    def tool_download_tags(executor)
      tool_calls = executor.calls.select do |argv, _|
        flag_indexes = argv.each_index.select { |index| argv[index] == "--pattern" }
        flag_indexes.any? { |index| argv[index + 1].start_with?("tebako-pkg-") }
      end
      tool_calls.map { |argv, _| argv[3] }.uniq
    end

    it "takes the previous release while the newest is still publishing its assets" do
      # tebako-runtime-ruby's v0.17.23 lost every macOS sign leg to this window.
      signer, client, executor = sign_with(tool_release: half_published, tool_assets: [],
                                           older: [{ release: complete, assets: tool_assets }])

      expect(signer.sign_release).to eq(:signed)

      expect(tool_download_tags(executor)).to eq(["v2.8.100"])
      expect(client.uploads.map { |u| u[:name] }).to include("pkg-a.asc")
    end

    it "does not walk past a newest release that carries the tool" do
      signer, client, executor = sign_with(tool_release: complete, tool_assets: tool_assets,
                                           older: [{ release: half_published, assets: tool_assets }])

      expect(signer.sign_release).to eq(:signed)

      expect(tool_download_tags(executor)).to eq(["v2.8.100"])
      # the common path costs what it always did — no release walk
      expect(client.attempts[:releases]).to eq(0)
    end

    it "needs the tool's .sha256 sidecar, and fails named when no recent release can serve it" do
      sidecar_less = [tool_assets.first] # the tool without its .sha256
      signer, = sign_with(tool_release: half_published, tool_assets: [],
                          older: [{ release: complete, assets: sidecar_less }])

      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError, /#{Regexp.escape(named_miss)}/)
    end

    it "never takes a draft" do
      signer, _client, executor = sign_with(tool_release: half_published, tool_assets: [],
                                            older: [{ release: draft, assets: tool_assets },
                                                    { release: complete, assets: tool_assets }])

      expect(signer.sign_release).to eq(:signed)

      expect(tool_download_tags(executor)).to eq(["v2.8.100"])
    end
  end

  # tebako-release#43: a bad product release must not stop every factory
  # publish. Every signer candidate is probed with the release key before
  # it is chosen; a failing candidate is skipped loudly and the walk goes
  # on to the previous complete release. TEBAKO_SIGNER_VERSION (or the
  # contract's signer_version) pins one release as the only candidate.
  describe "the signer probe and the explicit pin (tebako-release#43)" do
    let(:new) { Time.utc(2026, 9, 9) }
    let(:latest_release) { SignSpecRelease.new("https://api.test/releases/12", "v2.8.112") }
    let(:previous_release) { SignSpecRelease.new("https://api.test/releases/11", "v2.8.111") }
    let(:latest_tool_assets) { tool_assets_for("2.8.112") }
    let(:previous_tool_assets) { tool_assets_for("2.8.111") }

    def tool_assets_for(version)
      [SignSpecAsset.new(900, "tebako-pkg-#{version}-linux-gnu-x86_64", nil, new, "u/t"),
       SignSpecAsset.new(901, "tebako-pkg-#{version}-linux-gnu-x86_64.sha256", nil, new, "u/t.sha")]
    end

    def signer_with_signers(probe: FakeSignExecutor.new, env: enabled_env, config: nil,
                            older: [{ release: previous_release, assets: previous_tool_assets }],
                            tool_assets: latest_tool_assets)
      stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
      client = FakeSignClient.new(release: release, assets: [asset(1, "pkg-a", new)],
                                  tool_release: latest_release, tool_assets: tool_assets,
                                  older_tool_releases: older)
      signer = TebakoRelease::Signer.new(client: client, executor: probe, env: env, config: config)
      allow(signer).to receive(:sleep)
      [signer, client, probe]
    end

    def tool_download_tags(executor)
      tool_calls = executor.calls.select do |argv, _|
        argv.each_index.any? { |index| argv[index] == "--pattern" && argv[index + 1].start_with?("tebako-pkg-") }
      end
      tool_calls.map { |argv, _| argv[3] }.uniq
    end

    def signer_binary_for(executor, target)
      call = executor.calls.find { |argv, _| argv[1] == "sign" && argv.last == target }
      call[0][0]
    end

    it "uses the latest signer when the probe passes" do
      signer, _client, executor = signer_with_signers

      expect(signer.sign_release).to eq(:signed)

      expect(tool_download_tags(executor)).to eq(["v2.8.112"])
      expect(signer_binary_for(executor, "pkg-a")).to include("tebako-pkg-2.8.112-")
      probe_argv, = executor.calls.find { |argv, _| argv.last == "probe.txt" }
      expect(probe_argv[1..]).to eq(["sign", "--key-file", probe_argv[3], "--no-sums", "probe.txt"])
      expect(File.basename(probe_argv[3])).to eq("release-key.asc")
    end

    it "falls back to the previous complete release when the latest fails the probe, and logs the skip" do
      probe = FakeSignExecutor.new(probe_fail_versions: ["2.8.112"])
      signer, client, executor = signer_with_signers(probe: probe)

      expect { expect(signer.sign_release).to eq(:signed) }
        .to output(/skipping release v2\.8\.112: tebako-pkg-2\.8\.112-linux-gnu-x86_64 failed the signer probe/)
        .to_stdout

      expect(tool_download_tags(executor)).to eq(["v2.8.112", "v2.8.111"])
      expect(signer_binary_for(executor, "pkg-a")).to include("tebako-pkg-2.8.111-")
      expect(client.uploads.map { |u| u[:name] }).to include("pkg-a.asc")
    end

    it "skips a signer whose probe exits 0 without producing the .asc" do
      probe = FakeSignExecutor.new(probe_silent_versions: ["2.8.112"])
      signer, _client, executor = signer_with_signers(probe: probe)

      expect { expect(signer.sign_release).to eq(:signed) }
        .to output(/skipping release v2\.8\.112: .*the probe sign exited 0 but produced no probe\.txt\.asc/)
        .to_stdout
      expect(signer_binary_for(executor, "pkg-a")).to include("tebako-pkg-2.8.111-")
    end

    it "fails named naming every candidate and the engine's error when no candidate signs" do
      probe = FakeSignExecutor.new(probe_fail_versions: ["2.8.112", "2.8.111"])
      signer, client, = signer_with_signers(probe: probe)
      error = nil

      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError) { |raised| error = raised }

      expect(error.message).to include("none of the 2 provenance-checked",
                                       "tebako-pkg-2.8.112-linux-gnu-x86_64 from v2.8.112",
                                       "tebako-pkg-2.8.111-linux-gnu-x86_64 from v2.8.111",
                                       "passphrase-missing")
      expect(client.uploads).to be_empty
    end

    it "honours TEBAKO_SIGNER_VERSION as the only candidate, verified by its sidecar" do
      env = enabled_env.merge("TEBAKO_SIGNER_VERSION" => "2.8.111")
      signer, client, executor = signer_with_signers(env: env)

      expect(signer.sign_release).to eq(:signed)

      expect(tool_download_tags(executor)).to eq(["v2.8.111"])
      expect(executor.download_patterns).to include("tebako-pkg-2.8.111-linux-gnu-x86_64",
                                                    "tebako-pkg-2.8.111-linux-gnu-x86_64.sha256")
      expect(signer_binary_for(executor, "pkg-a")).to include("tebako-pkg-2.8.111-")
      expect(client.attempts[:latest_release]).to eq(0)
    end

    it "accepts the v-prefixed pin spelling" do
      env = enabled_env.merge("TEBAKO_SIGNER_VERSION" => "v2.8.111")
      signer, _client, executor = signer_with_signers(env: env)

      expect(signer.sign_release).to eq(:signed)
      expect(tool_download_tags(executor)).to eq(["v2.8.111"])
    end

    it "fails named when the pinned signer cannot sign, without walking to another release" do
      env = enabled_env.merge("TEBAKO_SIGNER_VERSION" => "2.8.112")
      probe = FakeSignExecutor.new(probe_fail_versions: ["2.8.112"])
      signer, client, executor = signer_with_signers(probe: probe, env: env)
      message = Regexp.new(
        "pinned signer tebako-pkg-2\\.8\\.112-linux-gnu-x86_64 from v2\\.8\\.112 " \
        "\\(TEBAKO_SIGNER_VERSION=v2\\.8\\.112\\) failed the signer probe — .*passphrase-missing"
      )

      expect do
        expect { signer.sign_release }.to raise_error(TebakoRelease::Signer::SigningGateError, message)
      end.not_to output(/skipping release/).to_stdout
      expect(tool_download_tags(executor)).to eq(["v2.8.112"])
      expect(client.uploads).to be_empty
    end

    it "fails named when the pinned release does not exist" do
      signer, = signer_with_signers(env: enabled_env.merge("TEBAKO_SIGNER_VERSION" => "2.8.999"))

      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError,
                        %r{pinned signer release v2\.8\.999 was not found in tamatebako/tebako})
    end

    it "fails named when the pinned release carries no tebako-pkg asset" do
      signer, = signer_with_signers(env: enabled_env.merge("TEBAKO_SIGNER_VERSION" => "2.8.111"),
                                    older: [{ release: previous_release, assets: [] }])

      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError,
                        /pinned signer release v2\.8\.111 carries no tebako-pkg linux-gnu-x86_64 asset/)
    end

    it "fails named on a malformed pin, never guessing" do
      signer, = signer_with_signers(env: enabled_env.merge("TEBAKO_SIGNER_VERSION" => "latest"))

      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError,
                        %r{TEBAKO_SIGNER_VERSION="latest" is not a tamatebako/tebako release tag or version})
    end

    it "verifies the pinned signer against the release's own .sha256 sidecar" do
      probe = FakeSignExecutor.new(tool_sha_ok: false)
      signer, = signer_with_signers(probe: probe,
                                    env: enabled_env.merge("TEBAKO_SIGNER_VERSION" => "2.8.111"))

      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError,
                        /signing tool tebako-pkg-2\.8\.111-linux-gnu-x86_64 failed its provenance check/)
    end

    it "reads signer_version from the factory contract when TEBAKO_SIGNER_VERSION is unset" do
      Dir.mktmpdir do |dir|
        contract = File.join(dir, "contract.yml")
        File.write(contract, "contract_version: 2\nsigner_version: \"v2.8.111\"\n")
        config = TebakoRelease::Config.new(repo: "tamatebako/tebako-runtime-ruby", language: "ruby",
                                           contract_yml: contract, adapter: SpecAdapter.new)
        signer, _client, executor = signer_with_signers(config: config)

        expect(signer.sign_release).to eq(:signed)
        expect(tool_download_tags(executor)).to eq(["v2.8.111"])
      end
    end

    it "prefers TEBAKO_SIGNER_VERSION over the contract's signer_version" do
      Dir.mktmpdir do |dir|
        contract = File.join(dir, "contract.yml")
        File.write(contract, "contract_version: 2\nsigner_version: \"v2.8.111\"\n")
        config = TebakoRelease::Config.new(repo: "tamatebako/tebako-runtime-ruby", language: "ruby",
                                           contract_yml: contract, adapter: SpecAdapter.new)
        env = enabled_env.merge("TEBAKO_SIGNER_VERSION" => "2.8.112")
        signer, _client, executor = signer_with_signers(config: config, env: env)

        expect(signer.sign_release).to eq(:signed)
        expect(tool_download_tags(executor)).to eq(["v2.8.112"])
      end
    end

    it "pins the signer in keyless mode too, with no probe (there is no key to probe)" do
      oidc_env = { "TEBAKO_RELEASE_SIGNING_ENABLED" => "true",
                   "TEBAKO_RELEASE_SIGNING_MODE" => "oidc",
                   "TEBAKO_SIGNING_AUTHORITY" => "https://authority.test",
                   "TEBAKO_SIGNING_AUDIENCE" => "tebako-release",
                   "TEBAKO_PKG_HOST_ID" => "linux-gnu-x86_64",
                   "TEBAKO_VERSION" => version,
                   "TEBAKO_SIGNER_VERSION" => "2.8.111" }
      signer, _client, executor = signer_with_signers(env: oidc_env)

      expect(signer.sign_release).to eq(:signed)

      expect(executor.calls.none? { |argv, _| argv.last == "probe.txt" }).to be(true)
      expect(signer_binary_for(executor, "pkg-a")).to include("tebako-pkg-2.8.111-")
    end
  end

  describe "the pqc arm (the dual-signature transition)" do
    let(:new) { Time.utc(2026, 9, 9) }
    let(:old) { Time.utc(2026, 9, 1) }
    let(:pqc_env) { enabled_env.merge("TEBAKO_PQC_RELEASE_SIGNING_KEY" => Base64.strict_encode64("PQC-KEY-BYTES")) }

    it "is inert while TEBAKO_PQC_RELEASE_SIGNING_KEY is unset — the pass is exactly what it was" do
      stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
      assets = [asset(1, "pkg-a", new)]
      signer, client, executor = signer_for(assets)
      allow(signer).to receive(:sleep)

      expect(signer.sign_release).to eq(:signed)

      expect(executor.calls.none? { |argv, _| argv.include?("--pqc-key-file") }).to be(true)
      expect(client.uploads.map { |u| u[:name] }).to contain_exactly("pkg-a.asc")
    end

    it "signs both arms with two keys, probes the arm first, and converges both sidecars" do
      stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
      assets = [asset(1, "pkg-a", new), asset(2, "pkg-b", new), asset(3, "pkg-b.asc", old)]
      signer, client, executor = signer_for(assets, env: pqc_env)
      allow(signer).to receive(:sleep)

      expect(signer.sign_release).to eq(:signed)

      # The probe runs through the pass's own flags, then every target
      # carries both keys.
      sign_calls = executor.calls.select { |argv, _| argv[1] == "sign" }
      expect(sign_calls[0][0].last).to eq("probe.txt")
      expect(sign_calls[1][0].last).to eq("probe.bin")
      expect(sign_calls.drop(2).map { |argv, _| argv.last }).to contain_exactly("pkg-a", "pkg-b")
      expect(sign_calls.drop(1).all? { |argv, _| argv.include?("--pqc-key-file") }).to be(true)
      key_files = flag_values(sign_calls, "--key-file")
      pqc_files = flag_values(sign_calls, "--pqc-key-file")
      expect(key_files.uniq.map { |f| File.basename(f) }).to eq(["release-key.asc"])
      expect(pqc_files.uniq.map { |f| File.basename(f) }).to eq(["release-pqc-key.asc"])
      expect(key_files.uniq).not_to eq(pqc_files.uniq)
      expect(client.uploads.map { |u| u[:name] })
        .to contain_exactly("pkg-a.asc", "pkg-a.pqc.asc", "pkg-b.asc", "pkg-b.pqc.asc")
    end

    it "fails named when armed but the runner's tool cannot serve the arm" do
      stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
      assets = [asset(1, "pkg-a", new), asset(2, "pkg-a.asc", new)]
      signer, client, executor = signer_for(assets, env: pqc_env, pqc_served: false)
      allow(signer).to receive(:sleep)

      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError,
                        /TEBAKO_PQC_RELEASE_SIGNING_KEY is armed .* cannot serve the pqc arm.*\.pqc\.asc/)
      expect(executor.sign_calls).to contain_exactly("probe.txt", "probe.bin")
      expect(client.uploads).to be_empty
    end

    it "fails named when the pinned tebako-pkg predates the flag — a declared arm never ships missing" do
      stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
      assets = [asset(1, "pkg-a", new)]
      signer, client, _executor = signer_for(assets, env: pqc_env, old_tool: true)
      allow(signer).to receive(:sleep)

      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError,
                        /cannot serve the pqc arm.*spec 09 §5b/)
      expect(client.uploads).to be_empty
    end

    it "fails named when the tool serves the probe but produces no .pqc.asc for a target" do
      stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
      assets = [asset(1, "pkg-a", new)]
      executor = FakeSignExecutor.new(pqc_target_missing: true)
      signer, client, = signer_for(assets, env: pqc_env, executor: executor)
      allow(signer).to receive(:sleep)

      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError,
                        /declared pqc arm produced no pkg-a\.pqc\.asc/)
      expect(client.uploads).to be_empty
    end

    it "holds the .pqc.asc to the stale rule only when the arm is served" do
      assets = [asset(1, "both", new), asset(2, "both.asc", new), asset(3, "both.pqc.asc", new),
                asset(4, "classical-only", new), asset(5, "classical-only.asc", new)]
      signer, = signer_for(assets)
      expect(signer.stale_targets(%w[both classical-only], assets)).to be_empty
      expect(signer.stale_targets(%w[both classical-only], assets, pqc: true))
        .to contain_exactly("classical-only")
      expect(signer.stale_targets(%w[both], [assets[0], assets[1], asset(6, "both.pqc.asc", old)], pqc: true))
        .to contain_exactly("both")
    end

    it "fails named when the pqc secret is not valid base64" do
      signer, = signer_for([], env: pqc_env.merge("TEBAKO_PQC_RELEASE_SIGNING_KEY" => "!!! not base64 !!!"))
      allow(signer).to receive(:find_release).and_return(release)
      expect { signer.sign_release }
        .to raise_error(TebakoRelease::Signer::SigningGateError,
                        /TEBAKO_PQC_RELEASE_SIGNING_KEY secret is not valid base64/)
    end
  end

  it "signs the leg's local bytes without a download when they hash to the listing's digest" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    new = Time.utc(2026, 9, 9)
    assets = [asset(1, "pkg-local", new)]
    signer, _client, executor = signer_for(assets)
    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "runtime-packages"))
      File.write(File.join(dir, "runtime-packages", "pkg-local"), "BYTES-pkg-local")
      Dir.chdir(dir) { expect(signer.sign_release).to eq(:signed) }
    end
    expect(executor.sign_calls).to eq(["probe.txt", "pkg-local"])
    # The tool itself downloads; the payload never does.
    expect(executor.download_patterns).to contain_exactly(
      "tebako-pkg-2.5.0-linux-gnu-x86_64", "tebako-pkg-2.5.0-linux-gnu-x86_64.sha256"
    )
  end

  it "reads the leg's local bytes from SIGN_LOCAL_DIR when set" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    new = Time.utc(2026, 9, 9)
    assets = [asset(1, "pkg-staged", new)]
    env = enabled_env.merge("SIGN_LOCAL_DIR" => "out/flavor-triplet")
    signer, _client, executor = signer_for(assets, env: env)
    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "out", "flavor-triplet"))
      File.write(File.join(dir, "out", "flavor-triplet", "pkg-staged"), "BYTES-pkg-staged")
      Dir.chdir(dir) { expect(signer.sign_release).to eq(:signed) }
    end
    expect(executor.sign_calls).to eq(["probe.txt", "pkg-staged"])
    # The staged bytes hashed to the listing's digest — no download.
    expect(executor.download_patterns).to contain_exactly(
      "tebako-pkg-2.5.0-linux-gnu-x86_64", "tebako-pkg-2.5.0-linux-gnu-x86_64.sha256"
    )
  end

  it "re-downloads when the local bytes disagree with the listing's digest" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    new = Time.utc(2026, 9, 9)
    assets = [asset(1, "pkg-drifted", new)]
    signer, _client, executor = signer_for(assets)
    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "runtime-packages"))
      File.write(File.join(dir, "runtime-packages", "pkg-drifted"), "STALE-LOCAL-BYTES")
      Dir.chdir(dir) { expect(signer.sign_release).to eq(:signed) }
    end
    expect(executor.sign_calls).to eq(["probe.txt", "pkg-drifted"])
    expect(executor.download_patterns).to include("pkg-drifted")
  end

  it "refuses to sign a download whose bytes disagree with the listing's digest" do
    new = Time.utc(2026, 9, 9)
    # The listing claims a digest the served bytes cannot have.
    lying = SignSpecAsset.new(1, "pkg-a", "sha256:#{"1" * 64}", new, "u/pkg-a")
    signer, = signer_for([lying])
    expect { signer.sign_release }
      .to raise_error(TebakoRelease::Signer::SigningGateError, /refusing to sign bytes the release does not serve/)
  end

  it "re-asks a listed-but-unserved asset (young release object) until the bytes arrive" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    stub_const("TebakoRelease::Signer::SERVED_BYTES_DELAYS", [0, 0, 0])
    new = Time.utc(2026, 9, 9)
    executor = FakeSignExecutor.new(unserved: { "pkg-lagged" => 2 })
    signer, = signer_for([asset(1, "pkg-lagged", new)], executor: executor)

    expect(signer.sign_release).to eq(:signed)

    expect(executor.sign_calls).to eq(["probe.txt", "pkg-lagged"])
    expect(executor.download_patterns.count("pkg-lagged")).to eq(3)
  end

  it "fails named when a listed asset never becomes servable within the budget" do
    stub_const("TebakoRelease::Signer::SERVED_BYTES_DELAYS", [0, 0])
    new = Time.utc(2026, 9, 9)
    executor = FakeSignExecutor.new(unserved: { "pkg-absent" => 99 })
    signer, = signer_for([asset(1, "pkg-absent", new)], executor: executor)
    expect { signer.sign_release }
      .to raise_error(TebakoRelease::Signer::SigningGateError, /no assets to download/)
  end

  it "fails named when the listing carries no digest for a target" do
    new = Time.utc(2026, 9, 9)
    digestless = SignSpecAsset.new(1, "pkg-a", nil, new, "u/pkg-a")
    signer, = signer_for([digestless])
    expect { signer.sign_release }
      .to raise_error(TebakoRelease::Signer::SigningGateError, /carries no digest for pkg-a/)
  end

  it "fetches the signing tool for this runner's platform (windows carries the .exe suffix)" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    new = Time.utc(2026, 9, 9)
    windows_tool_assets = [
      SignSpecAsset.new(911, "tebako-pkg-2.5.0-windows-ucrt64.exe", nil, new, "u/tw"),
      SignSpecAsset.new(912, "tebako-pkg-2.5.0-windows-ucrt64.exe.sha256", nil, new, "u/tw.sha")
    ]
    client = FakeSignClient.new(release: release, assets: [asset(1, "pkg-win", new)],
                                tool_release: tool_release, tool_assets: windows_tool_assets)
    executor = FakeSignExecutor.new
    signer = TebakoRelease::Signer.new(client: client, executor: executor,
                                       env: enabled_env.merge("TEBAKO_PKG_HOST_ID" => "windows-ucrt64"))
    expect(signer.sign_release).to eq(:signed)
    expect(executor.download_patterns).to include("tebako-pkg-2.5.0-windows-ucrt64.exe",
                                                  "tebako-pkg-2.5.0-windows-ucrt64.exe.sha256")
  end

  it "names the detected host id when the tool asset is missing (no TEBAKO_PKG_HOST_ID)" do
    new = Time.utc(2026, 9, 9)
    env = enabled_env.except("TEBAKO_PKG_HOST_ID")
    # An EMPTY tool release: the detected host id varies with the spec
    # host (the default fake carries only linux-gnu-x86_64, which a linux
    # CI runner would find), so the missing-asset case must be host-free.
    client = FakeSignClient.new(release: release, assets: [asset(1, "pkg-a", new)],
                                tool_release: tool_release, tool_assets: [])
    signer = TebakoRelease::Signer.new(client: client, executor: FakeSignExecutor.new, env: env)
    host_id = TebakoRelease::Platform.new.host_id
    expect { signer.sign_release }
      .to raise_error(TebakoRelease::Signer::SigningGateError, /no tebako-pkg #{Regexp.escape(host_id)} asset/)
  end

  it "refuses to run a signing tool whose provenance digest disagrees" do
    new = Time.utc(2026, 9, 9)
    signer, = signer_for([asset(1, "pkg-a", new)], executor: FakeSignExecutor.new(tool_sha_ok: false))
    expect { signer.sign_release }
      .to raise_error(TebakoRelease::Signer::SigningGateError, /provenance check/)
  end

  it "fails named when an upload never converges" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    new = Time.utc(2026, 9, 9)
    assets = [asset(1, "pkg-a", new)]
    # An upload that never joins the listing: the convergence poll can
    # never see the .asc's digest.
    client = FakeSignClient.new(release: release, assets: assets,
                                tool_release: tool_release, tool_assets: tool_assets)
    def client.upload_asset(_url, _path, content_type:, name:)
      @uploads << { name: name, content_type: content_type }
      nil
    end
    signer = TebakoRelease::Signer.new(client: client, executor: FakeSignExecutor.new, env: enabled_env)
    expect { signer.sign_release }
      .to raise_error(TebakoRelease::Signer::SigningGateError, /did not converge/)
  end

  it "rides a quota 403 out on a release-assets listing instead of dying mid-pass (tebako-release#14)" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    new = Time.utc(2026, 9, 9)
    signer, client, = signer_for([asset(1, "pkg-quota", new)])
    allow(signer).to receive(:sleep)
    client.fail_next(:release_assets, too_many_requests("retry-after" => "1"))

    expect(signer.sign_release).to eq(:signed)

    # The failed listing re-asked inside the wrapper: tool listing (403 +
    # retry) + pass-start. The coverage assertion reads the pass's own
    # convergence records (tebako-release#3) — no re-listing.
    expect(client.attempts[:release_assets]).to eq(3)
  end

  it "converges on a release object a concurrent leg just created (read-after-create visibility)" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    stub_const("TebakoRelease::Convergence::RELEASE_VISIBILITY_DELAYS", [0, 0, 0])
    new = Time.utc(2026, 9, 9)
    signer, client, = signer_for([asset(1, "pkg-fresh", new)])
    allow(signer).to receive(:sleep)
    2.times { client.fail_next(:release_for_tag, Octokit::NotFound.new) }

    expect(signer.sign_release).to eq(:signed)

    expect(client.attempts[:release_for_tag]).to eq(3)
  end

  it "re-asks a download while gh's read path has not found the fresh release object (tebako-release#13)" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    stub_const("TebakoRelease::Signer::SERVED_BYTES_DELAYS", [0, 0, 0])
    new = Time.utc(2026, 9, 9)
    executor = FakeSignExecutor.new(unfound: { "pkg-fresh" => 2 })
    signer, = signer_for([asset(1, "pkg-fresh", new)], executor: executor)

    expect(signer.sign_release).to eq(:signed)

    expect(executor.sign_calls).to eq(["probe.txt", "pkg-fresh"])
    expect(executor.download_patterns.count("pkg-fresh")).to eq(3)
  end

  it "waits for the delete to leave the single-asset read path before re-uploading (tebako-release#12)" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    old = Time.utc(2026, 9, 1)
    new = Time.utc(2026, 9, 9)
    signer, client, = signer_for([asset(1, "pkg-b", new), asset(4, "pkg-b.asc", old)])
    client.delete_propagation = 2
    sleeps = []
    allow(signer).to receive(:sleep) { |pause| sleeps << pause }

    expect(signer.sign_release).to eq(:signed)

    expect(client.deletes).to eq([4])
    # Two polls at the propagation interval while the delete lags, the
    # name-release grace after the visible absence, then the cycle pause.
    expect(sleeps).to eq([2, 2, 15, 0])
  end

  it "fails fast and named when the delete never propagates (a resumable red beats a wedge)" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    old = Time.utc(2026, 9, 1)
    new = Time.utc(2026, 9, 9)
    signer, client, = signer_for([asset(1, "pkg-b", new), asset(4, "pkg-b.asc", old)])
    client.delete_propagation = 999
    allow(signer).to receive(:sleep)
    now = 0.0
    allow(signer).to receive(:monotonic_now) { now += 200 }

    expect { signer.sign_release }
      .to raise_error(TebakoRelease::Signer::SigningGateError, /has not propagated/)
  end

  it "rides the 422 already_exists race by re-learning the record and cycling" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    new = Time.utc(2026, 9, 9)
    signer, client, = signer_for([asset(1, "pkg-race", new)])
    allow(signer).to receive(:sleep)
    client.fail_next(:upload, Octokit::UnprocessableEntity.new(status: 422,
                                                               body: "Validation Failed: the asset name already_exists",
                                                               response_headers: {}))

    expect(signer.sign_release).to eq(:signed)

    expect(client.attempts[:upload]).to eq(2)
  end

  it "fails fast and named on a 422 that is not the deletion-propagation race" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    new = Time.utc(2026, 9, 9)
    signer, client, = signer_for([asset(1, "pkg-bad", new)])
    allow(signer).to receive(:sleep)
    client.fail_next(:upload, Octokit::UnprocessableEntity.new(status: 422,
                                                               body: "Validation Failed: file too large",
                                                               response_headers: {}))

    expect { signer.sign_release }
      .to raise_error(TebakoRelease::Signer::SigningGateError, /not the deletion-propagation race/)

    expect(client.attempts[:upload]).to eq(1)
  end

  it "keeps the pass's request shape inside the single-asset budget (tebako-release#14)" do
    stub_const("TebakoRelease::Signer::CONVERGENCE_DELAYS", [0, 0, 0])
    new = Time.utc(2026, 9, 9)
    signer, client, = signer_for([asset(1, "pkg-x", new), asset(2, "pkg-y", new)])

    expect(signer.sign_release).to eq(:signed)

    # The full listings: the tool release and the pass-start one — never a
    # re-listing per convergence cycle, and no coverage re-listing
    # (tebako-release#3: the per-name convergence records ARE the coverage
    # proof).
    expect(client.attempts[:release_assets]).to eq(2)
    # …and no release walk on the common path (the newest tool release
    # carries the tool): the walk lists older releases only on a miss.
    expect(client.attempts[:releases]).to eq(0)
    # The convergence polls ride the single-asset endpoint, one per cycle.
    expect(client.attempts[:release_asset]).to eq(2)
    # Two signed targets, eight requests in total — the catalog fleet's
    # ~90 legs stay far inside the token's 5,000/h window.
    expect(client.attempts.values.sum).to eq(8)
  end

  it "budgets the convergence window for campaign-scale concurrency (tebako-release#15)" do
    delays = TebakoRelease::Signer::CONVERGENCE_DELAYS
    expect(delays.size).to be >= 8
    expect(delays.sum).to be_between(180, 360)
  end

  it "jitters convergence pauses within the ±40% window and keeps zero pauses zero" do
    samples = Array.new(1000) { TebakoRelease::Signer.jittered(50) }
    expect(samples).to all(be_within(20).of(50))
    expect(TebakoRelease::Signer.jittered(0)).to eq(0)
  end

  # Spec 38 §7: the signature siblings on the OCI runtime-bundle lane —
  # after the leg signs and converges the bundle's `.asc` (and the PQC
  # arm's `.pqc.asc`), the same leg pushes them under their digest-derived
  # sibling tags keyed by the signed bundle blob.
  describe "OCI signature sibling publishing (spec 38 §7)" do
    let(:oci_transport) { ScriptedTransport.new }
    let(:bundle_name) { "tebako-runtime-#{version}-ruby-3.3.9-macos-arm64.tar.gz" }
    let(:bundle_sha) { Digest::SHA256.hexdigest("BYTES-#{bundle_name}") }
    let(:oci_config) do
      TebakoRelease::Config.new(repo: "tamatebako/tebako-runtime-ruby", language: "ruby",
                                contract_yml: File.join(REPO_ROOT, "spec", "fixtures", "contract.yml"),
                                adapter: BundleSpecAdapter.new,
                                oci_repo: "tfs+oci://registry.example/tamatebako/tebako-runtime-ruby")
    end
    let(:keyid) { "0123456789abcdef" }

    def oci_publisher
      injected = TebakoRelease::Oci::Client.new(transport: oci_transport, credentials: StubCredentials.new)
      TebakoRelease::Oci::Publisher.new(config: oci_config, env: { "DOCKER_CONFIG" => "/nonexistent" },
                                        client: injected)
    end

    def script_sig_push(tag)
      oci_transport.expect(:get, "/manifests/#{tag}", status: 404)
      oci_transport.expect(:post, "blobs/uploads/?mount=", status: 201)
      oci_transport.expect(:post, "blobs/uploads/?mount=", status: 201)
      oci_transport.expect(:put, "/manifests/#{tag}", status: 201)
    end

    def signer_with_oci(assets, env:, executor:)
      client = FakeSignClient.new(release: release, assets: assets,
                                  tool_release: tool_release, tool_assets: tool_assets)
      TebakoRelease::Signer.new(client: client, executor: executor, env: env,
                                config: oci_config, oci_publisher: oci_publisher)
    end

    it "pushes the classical and PQC signature siblings when it signs the bundle" do
      assets = [asset(1, bundle_name, Time.utc(2026, 9, 1))]
      env = enabled_env.merge("TEBAKO_PQC_RELEASE_SIGNING_KEY" => Base64.strict_encode64("PQC-KEY-BYTES"),
                              "TEBAKO_RELEASE_SIGNING_KEYID" => keyid)
      script_sig_push("sha256-#{bundle_sha}.asc")
      script_sig_push("sha256-#{bundle_sha}.pqc.asc")

      signer = signer_with_oci(assets, env: env, executor: FakeSignExecutor.new)
      signer.sign_release

      expect(oci_transport.pending?).to be(false)
      classical_manifest = JSON.parse(oci_transport.requests[3][:body])
      expect(oci_transport.requests[3][:url]).to end_with("/manifests/sha256-#{bundle_sha}.asc")
      expect(classical_manifest["artifactType"]).to eq("application/vnd.tebako.signature.v1")
      expect(classical_manifest["layers"][0]["digest"]).to eq("sha256:#{Digest::SHA256.hexdigest("ASC-#{bundle_name}")}")
      expect(classical_manifest["annotations"]["org.opencontainers.image.title"]).to eq("#{bundle_name}.asc")
      expect(classical_manifest["annotations"]["org.tebako.signature.subject"]).to eq("sha256:#{bundle_sha}")
      expect(classical_manifest["annotations"]["org.tebako.signature.keyid"]).to eq(keyid)

      pqc_manifest = JSON.parse(oci_transport.requests[7][:body])
      expect(oci_transport.requests[7][:url]).to end_with("/manifests/sha256-#{bundle_sha}.pqc.asc")
      expect(pqc_manifest["layers"][0]["digest"]).to eq("sha256:#{Digest::SHA256.hexdigest("PQC-#{bundle_name}")}")
      expect(pqc_manifest["annotations"]["org.opencontainers.image.title"]).to eq("#{bundle_name}.pqc.asc")
    end

    it "pushes standing (non-stale) signature siblings on a resumed leg" do
      t0 = Time.utc(2026, 9, 1)
      assets = [asset(1, bundle_name, t0),
                asset(2, "#{bundle_name}.asc", t0 + 60),
                asset(3, "#{bundle_name}.pqc.asc", t0 + 60)]
      env = enabled_env.merge("TEBAKO_RELEASE_SIGNING_KEYID" => keyid)
      script_sig_push("sha256-#{bundle_sha}.asc")
      script_sig_push("sha256-#{bundle_sha}.pqc.asc")

      signer = signer_with_oci(assets, env: env, executor: FakeSignExecutor.new(pqc_served: false))
      signer.sign_release

      expect(oci_transport.pending?).to be(false)
      classical_manifest = JSON.parse(oci_transport.requests[3][:body])
      expect(classical_manifest["annotations"]["org.tebako.signature.subject"]).to eq("sha256:#{bundle_sha}")
      expect(oci_transport.requests[7][:url]).to end_with("/manifests/sha256-#{bundle_sha}.pqc.asc")
    end
  end
end

# The real executor's transient class: 5xx and the intermediary 403 earn
# a bounded re-ask (0.16.24's publish lost a signing leg to an HTTP 500
# after every asset had converged); deterministic failures raise at once.
RSpec.describe TebakoRelease::Signer::ShellExecutor do
  subject(:executor) { described_class.new }

  def capture3_queue(*results)
    calls = []
    allow(Open3).to receive(:capture3) do |*argv, **|
      calls << argv
      out, err, code = results[[calls.length - 1, results.length - 1].min]
      [out, err, instance_double(Process::Status, success?: code.zero?, exitstatus: code)]
    end
    calls
  end

  it "retries a 5xx and returns the first success" do
    calls = capture3_queue(["", "HTTP 500", 1], ["ok-bytes", "", 0])
    allow(executor).to receive(:sleep)
    expect(executor.run("gh", "release", "download", "vX")).to eq("ok-bytes")
    expect(calls.length).to eq(2)
  end

  it "raises immediately on a deterministic failure (no retry budget spent)" do
    calls = capture3_queue(["", "HTTP 404 Not Found", 1])
    expect { executor.run("gh", "release", "download", "vX") }
      .to raise_error(TebakoRelease::Signer::SigningGateError, /NAMED FAILURE.*404/)
    expect(calls.length).to eq(1)
  end

  it "spends the whole budget on a persistent transient, then names it" do
    calls = capture3_queue(["", "Error from intermediary with HTTP status code 403", 1])
    allow(executor).to receive(:sleep)
    expect { executor.run("gh", "release", "download", "vX") }
      .to raise_error(TebakoRelease::Signer::SigningGateError, /NAMED FAILURE.*intermediary/)
    expect(calls.length).to eq(TebakoRelease::Signer::ShellExecutor::ATTEMPTS)
  end
end
