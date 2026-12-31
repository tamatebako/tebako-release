# frozen_string_literal: true

# Copyright (c) 2025-2026 [Ribose Inc](https://www.ribose.com).
# All rights reserved.
# This file is a part of tamatebako
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
# ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
# TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
# PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS
# BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
# CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
# THE POSSIBILITY OF SUCH DAMAGE.

require "octokit"
require "digest"
require "fileutils"
require "open3"
require "pathname"
require "tmpdir"
require "yaml"

module TebakoRelease
  # Signs one factory release (tebako spec 09 §5, the no-fold rule): EVERY
  # served name carries its own detached OpenPGP .asc — the runtime
  # packages, the env images, the dll facets, AND the derived metadata
  # (the per-asset .sha256 sidecars, the per-package .manifest.json
  # shards, the .contract.yaml cards). Nothing folds into a signed
  # monolith: spec 13 §2a's de-rendezvous retired the monolithic
  # manifest.json and SHA256SUMS.txt as release assets (each shard IS its
  # release-index entry; consumers derive the monoliths from the shards),
  # so no monolith .asc exists either. Each build leg signs its own fresh
  # bytes in-leg, in the same invocation that published them — the
  # write-once names that leg owns alone.
  #
  # The signing tool is the LATEST tamatebako/tebako release's tebako-pkg
  # for THIS runner's platform (TEBAKO_PKG_HOST_ID overrides the
  # detection), pinned by asset name and sha256-verified against that
  # release's own sidecar before it runs. Each candidate is PROBED with
  # the release key (a one-line detached sign, the product's
  # sign-release.sh probe) before it is chosen: a signer that cannot sign
  # the key (v2.8.112's `passphrase-missing`) is skipped loudly and the
  # walk continues to the previous complete release, so one bad product
  # release never stops every factory publish. TEBAKO_SIGNER_VERSION (or
  # a `signer_version` field in the factory contract) pins one release's
  # tebako-pkg as the only candidate, verified by its sidecar and failing
  # named when it cannot sign. Every signed byte is provenance-checked
  # against the release listing's digest: the leg's own workspace bytes
  # are used only when they hash to the listed digest; a download that
  # disagrees with the listing is never signed.
  #
  # Gate (the spec 31 §5 house style): TEBAKO_RELEASE_SIGNING_ENABLED=true
  # arms the pass; disarmed exits 0 and the release ships unsigned
  # (unsigned stays first-class — spec 09 §3). SIGN_ONLY_STEMS scopes the
  # pass to the caller's own write-once names (the in-leg case); empty
  # signs everything stale (the operator backfill case).
  #
  # Signing mode (spec 09 §11.7): TEBAKO_RELEASE_SIGNING_MODE selects how
  # the pass signs — unset / "key-file" keeps the long-lived key-file arm
  # (armed + an empty TEBAKO_RELEASE_SIGNING_KEY is a fast named failure),
  # while "oidc" is the keyless arm: it carries NO key material, requires
  # TEBAKO_SIGNING_AUTHORITY and TEBAKO_SIGNING_AUDIENCE, refuses a key
  # secret in the env (fail closed), and invokes the pinned tebako-pkg
  # keyless sign verb (spec 09 §11.8:
  # `tebako-pkg sign --keyless --authority <url> --audience <aud> --no-sums
  # <name>`) for every stale target. The authority returns the arms its
  # policy allows (classical, or classical+pqc); each returned `.asc` /
  # `.pqc.asc` is converged onto the release and the existing
  # `tebako-pkg verify` step runs unchanged against the unchanged keyring.
  # Any other mode spelling is a named failure, never a guess.
  #
  # The PQC arm (spec 09 §5b's dual-signature transition):
  # TEBAKO_PQC_RELEASE_SIGNING_KEY — base64, like the classical secret —
  # names the SECOND key whose composite arm signs `<asset>.pqc.asc`
  # beside every `.asc`; the classical arm keeps the key every toolchain
  # reads. Unset, the pass is exactly what it was. The arm is probed
  # before anything is signed: armed, a tool that cannot serve it fails
  # the pass by name — a shard on a PQC-armed line declares
  # `pqc_signature`, and a declared arm without its `.pqc.asc` is an
  # invalid signing state (spec 09 §5's per-arm rule).
  #
  # The ONE implementation every factory consumes — lifted from
  # tebako-runtime-ruby's scripts/sign_release.rb; the consuming repo is
  # declared through TebakoRelease.configure (or TEBAKO_RELEASE_REPO),
  # never by editing a copy.
  class Signer # rubocop:disable Metrics/ClassLength
    # Every GitHub call below rides the shared convergence wrapper (quota
    # ride-outs, transient retries, the release-visibility and
    # deletion-propagation budgets) — tebako-release#14's sign legs died
    # on terminal 403s mid-convergence; no call escapes the wrapper now.
    include Convergence

    # Armed-but-cannot, provenance, and coverage failures: the pass never
    # ships a partially signed release silently.
    class SigningGateError < StandardError; end

    # A signer candidate that failed the one-line signer probe (it could not
    # detach-sign with the release key): internal, drives the walk to the
    # next candidate. The pass itself fails with SigningGateError.
    class SignerProbeFailure < StandardError; end

    # This run's fresh package bytes, materialized in the leg's workspace —
    # signing prefers them over a re-download, but only when they hash to
    # the release listing's digest (only a backfill onto an older release
    # downloads). SIGN_LOCAL_DIR points a consumer whose legs stage bytes
    # elsewhere (openjdk's out/<flavor>-<triplet>/) at this run's dir.
    LOCAL_PACKAGES_DIR = "runtime-packages"

    # The signing mode grammar (spec 09 §11.7): unset / "key-file" is the
    # existing long-lived-key arm; "oidc" is the keyless authority arm.
    SIGNING_MODE_KEY_FILE = "key-file"
    SIGNING_MODE_OIDC = "oidc"

    # The key secrets an oidc-mode leg must NOT carry (spec 09 §11.7): the
    # authority holds the instrument; CI holds no key material at all.
    KEY_MATERIAL_ENVS = %w[TEBAKO_RELEASE_SIGNING_KEY TEBAKO_PQC_RELEASE_SIGNING_KEY].freeze

    # upload convergence: a tiny metadata asset either lands or cycles.
    # Campaign-scale concurrency — dozens of sign legs replacing .asc
    # assets on one release object — makes the 422 delete-propagation
    # race routine, so the budget is ten jittered cycles over ~4–5
    # minutes (tebako-release#15); the jitter keeps concurrently failing
    # legs from re-colliding on the same propagation windows in lockstep.
    CONVERGENCE_DELAYS = [5, 10, 15, 20, 30, 30, 30, 30, 40, 40].freeze
    CONVERGENCE_JITTER = 0.4

    # A convergence pause scaled by 1 ± CONVERGENCE_JITTER. A zero pause
    # stays zero, so spec-stubbed delay lists keep their determinism.
    def self.jittered(pause)
      pause * (1 + (((rand * 2) - 1) * CONVERGENCE_JITTER))
    end

    # served-bytes convergence: a young release object lists an asset before
    # the byte store serves it (the runtime-ruby 0.16.28 republish's
    # sign-step class — the listing had converged, the download 404ed as
    # "no assets"); bounded re-asks, then the named failure stands.
    SERVED_BYTES_DELAYS = [5, 10, 20, 40, 80].freeze
    # How many recent tool releases the signer walks for one that carries
    # its tool (a tebako release publishes ~300 assets over tens of minutes).
    TOOL_RELEASE_LOOKBACK = 8

    # The young-release wordings the download re-ask loop retries (the
    # operation class b): the name came FROM the release listing (or the
    # leg just published it), so gh's "no assets to download" — and a fresh
    # release object's own "release not found" (the 2026-10-02/03
    # force_rebuild's sidecar-fetch deaths, tebako-release#13) — are the
    # read path trailing the write, never absence. Every other named
    # failure (auth, usage, a genuinely gone release past the budget)
    # raises at once.
    YOUNG_RELEASE_WORDINGS = ["no assets to download", "release not found"].freeze

    def initialize(client: nil, executor: nil, env: ENV, config: nil, oci_publisher: nil)
      @env = env
      @config = config || TebakoRelease.config
      @client = client || Octokit::Client.new(access_token: @env.fetch("GITHUB_TOKEN"), auto_paginate: true)
      @executor = executor || ShellExecutor.new
      @oci_publisher = oci_publisher
      # TEBAKO_RELEASE_TAG decouples the target tag from the version
      # (the line-shard republication; asset names stay version-branded).
      @tag = @env.fetch("TEBAKO_RELEASE_TAG") { "v#{@env.fetch("TEBAKO_VERSION")}" }
    end

    # The one public verb. Returns :disarmed or :signed.
    def sign_release # rubocop:disable Metrics/AbcSize, Metrics/MethodLength, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity
      unless enabled?
        puts "release signing disarmed (TEBAKO_RELEASE_SIGNING_ENABLED != 'true') — unsigned-first (spec 09 §3)"
        return :disarmed
      end
      mode = signing_mode
      if mode == SIGNING_MODE_OIDC
        validate_oidc_config!
        puts "release signing mode: oidc (event=signing-mode mode=oidc) " \
             "authority=#{signing_authority} audience=#{signing_audience}"
      elsif signing_key.empty?
        raise SigningGateError,
              "NAMED FAILURE: TEBAKO_RELEASE_SIGNING_ENABLED=true but the TEBAKO_RELEASE_SIGNING_KEY secret is not set"
      end

      release = find_release
      Dir.mktmpdir do |dir|
        work = Pathname.new(dir)
        key_file = mode == SIGNING_MODE_KEY_FILE ? materialize_key(work) : nil
        tool = fetch_verified_tool(work, key_file)
        pqc_key_file = mode == SIGNING_MODE_KEY_FILE ? materialize_pqc_key(work) : nil
        assets = with_transient_retries("release assets") { @client.release_assets(release.url) }
        targets = signature_targets(assets.map(&:name))
        pqc_served = pqc_key_file && pqc_arm_served?(work, tool, key_file, pqc_key_file)
        assert_pqc_arm_served!(pqc_key_file, pqc_served)
        stale = stale_targets(targets, assets, pqc: pqc_served)
        puts "#{@tag}: #{targets.size} signature targets, #{stale.size} need (re)signing"
        by_name = assets.to_h { |asset| [asset.name, asset] }
        converged = []
        stale.each do |name|
          digest = listed_sha(by_name.fetch(name))
          if digest.empty?
            raise SigningGateError,
                  "NAMED FAILURE: the release listing carries no digest for #{name} — " \
                  "signing needs the listing's sha256 to prove the signed bytes are the served bytes"
          end

          sign_one(work, key_file, tool, release, name, digest, by_name["#{name}.asc"],
                   pqc_served ? pqc_key_file : nil, by_name["#{name}.pqc.asc"])
          converged << name
        end
        assert_coverage!(targets, stale, converged)
        push_oci_preexisting_signatures(work, targets, stale, assets)
      end
      :signed
    end

    # The asset names that carry a .asc (spec 09 §5's no-fold rule): every
    # served name — payloads, .sha256 sidecars, .manifest.json shards,
    # .contract.yaml cards — except the .asc files themselves. SIGN_ONLY_STEMS
    # scopes the set to the caller's write-once names: a name matches when it
    # IS the stem or starts with "<stem>." (stems end in the platform id, so
    # one package's stem can never swallow another package's names).
    def signature_targets(asset_names)
      # The listing is paginated while other legs publish: a page shift
      # can repeat one asset across pages. A duplicated target would be
      # signed twice and the second signature (a fresh OpenPGP creation
      # time) would try to replace the first .asc — the delete/upload
      # 422 wedge. One name, one signing pass.
      names = asset_names.reject { |name| name.end_with?(".asc") }.uniq
      stems = sign_only_stems
      return names.sort if stems.empty?

      names.select { |name| stems.any? { |stem| name == stem || name.start_with?("#{stem}.") } }.sort
    end

    # The targets whose .asc is absent or older than the asset itself: a
    # replaced asset invalidates its signature (new bytes), an untouched
    # asset keeps it (a detached signature over unchanged bytes stays
    # valid — re-signing would only churn the release). With `pqc:` the
    # `.pqc.asc` sidecar is held to the same rule — and only then: on a
    # runner that cannot serve the arm its permanent absence must never
    # make every target stale on every pass.
    def stale_targets(targets, assets, pqc: false)
      by_name = assets.to_h { |asset| [asset.name, asset] }
      targets.select do |name|
        stale_signature?(by_name, name, ".asc") ||
          (pqc && stale_signature?(by_name, name, ".pqc.asc"))
      end
    end

    private

    def enabled?
      @env["TEBAKO_RELEASE_SIGNING_ENABLED"] == "true"
    end

    # The mode grammar (spec 09 §11.7): unset / "key-file" is the existing
    # key-file arm; "oidc" is the keyless authority arm; anything else is a
    # named failure, never a guess.
    def signing_mode
      @signing_mode ||= resolve_signing_mode
    end

    def resolve_signing_mode
      value = (@env["TEBAKO_RELEASE_SIGNING_MODE"] || "").strip
      return SIGNING_MODE_KEY_FILE if value.empty?
      return value if [SIGNING_MODE_KEY_FILE, SIGNING_MODE_OIDC].include?(value)

      raise SigningGateError,
            "NAMED FAILURE: TEBAKO_RELEASE_SIGNING_MODE=#{value.inspect} is not a signing mode " \
            "(expected #{SIGNING_MODE_KEY_FILE.inspect} or #{SIGNING_MODE_OIDC.inspect}; spec 09 §11.7)"
    end

    def keyless?
      signing_mode == SIGNING_MODE_OIDC
    end

    # The keyless authority configuration (spec 09 §11.1): explicit in the
    # leg's env, never defaulted.
    def signing_authority
      (@env["TEBAKO_SIGNING_AUTHORITY"] || "").strip
    end

    def signing_audience
      (@env["TEBAKO_SIGNING_AUDIENCE"] || "").strip
    end

    # Fail closed before any tool runs: an oidc-mode leg carries NO key
    # material (spec 09 §11.7) and names both its authority and audience
    # (spec 09 §11.8).
    def validate_oidc_config! # rubocop:disable Metrics/MethodLength, Metrics/AbcSize
      key_envs = KEY_MATERIAL_ENVS.reject { |var| (@env[var] || "").strip.empty? }
      unless key_envs.empty?
        raise SigningGateError,
              "NAMED FAILURE: TEBAKO_RELEASE_SIGNING_MODE=oidc carries no key material — " \
              "#{key_envs.join(", ")} is set; unset the signing key secret(s) for keyless signing (spec 09 §11.7)"
      end
      missing = []
      missing << "TEBAKO_SIGNING_AUTHORITY" if signing_authority.empty?
      missing << "TEBAKO_SIGNING_AUDIENCE" if signing_audience.empty?
      return if missing.empty?

      raise SigningGateError,
            "NAMED FAILURE: TEBAKO_RELEASE_SIGNING_MODE=oidc requires #{missing.join(" and ")} (spec 09 §11.8)"
    end

    def signing_key
      (@env["TEBAKO_RELEASE_SIGNING_KEY"] || "").strip
    end

    # The second key of the dual-signature transition (nil = unset).
    def pqc_signing_key
      value = (@env["TEBAKO_PQC_RELEASE_SIGNING_KEY"] || "").strip
      value.empty? ? nil : value
    end

    # The in-leg scope: comma/space-separated package stems this invocation
    # owns (e.g. "tebako-runtime-0.17.0-3.4.2-macos-arm64"). Empty means the
    # operator backfill case — every stale target on the release.
    def sign_only_stems
      (@env["SIGN_ONLY_STEMS"] || "").split(/[\s,]+/)
    end

    # This run's fresh-bytes dir (the LOCAL_PACKAGES_DIR constant's
    # rationale): SIGN_LOCAL_DIR overrides it for consumers whose legs
    # stage their publish bytes outside runtime-packages/.
    def local_packages_dir
      @env["SIGN_LOCAL_DIR"] || LOCAL_PACKAGES_DIR
    end

    # The platform this pass runs on — the signing tool's asset name flows
    # from it (TEBAKO_PKG_HOST_ID pins it in CI/specs; the Platform model
    # detects it otherwise).
    def tool_host_id
      @tool_host_id ||= @env["TEBAKO_PKG_HOST_ID"] || Platform.new.host_id
    end

    # The tebako-pkg asset name grammar on a tamatebako/tebako release, for
    # this runner's platform (windows carries the .exe suffix).
    def tool_asset_pattern
      suffix = tool_host_id.start_with?("windows") ? ".exe" : ""
      /\Atebako-pkg-\d+\.\d+\.\d+-#{Regexp.escape(tool_host_id)}#{Regexp.escape(suffix)}\z/
    end

    # Read-after-create convergence (the operation class b): on a fresh
    # per-line release object a sign leg can schedule AHEAD of the publish
    # leg's create becoming readable — the 2026-10-02/03 force_rebuild
    # fan-out died on exactly this. Poll for visibility on the bounded
    # budget (each poll rides the wrapper, so a quota burst stretches the
    # wait inside the call), then the named failure stands.
    def find_release
      find_release_once || await_release_visibility
    end

    def find_release_once
      with_transient_retries("release for tag #{@tag}") { @client.release_for_tag(@config.repo, @tag) }
    rescue Octokit::NotFound
      nil
    end

    def await_release_visibility
      RELEASE_VISIBILITY_DELAYS.each do |pause|
        puts "#{@tag}: the release object is not visible yet (a concurrent leg just created it) — " \
             "re-asking in #{pause}s"
        sleep pause
        release = find_release_once
        return release if release
      end
      raise SigningGateError, "NAMED FAILURE: no release found for tag #{@tag} — nothing to sign"
    end

    # The signing subkey export, base64-decoded to a 0600 file that lives
    # and dies with the pass's tmpdir. The secret IS the base64 text —
    # `[key].pack("m0")` (Array#pack) would ENCODE it a second time and an
    # armed run could only die on rnp's BadFormat; the python factory's
    # rehearsal (real tebako-pkg, throwaway key) caught it — the spec
    # fakes never run real rnp. Garbage secrets fail named, never raw.
    def materialize_key(work)
      materialize_key_from(signing_key, "release-key.asc", "TEBAKO_RELEASE_SIGNING_KEY", work)
    end

    def materialize_pqc_key(work)
      return nil if pqc_signing_key.nil?

      materialize_key_from(pqc_signing_key, "release-pqc-key.asc", "TEBAKO_PQC_RELEASE_SIGNING_KEY", work)
    end

    def materialize_key_from(secret, name, var, work)
      key_file = work.join(name)
      begin
        key_file.write(secret.unpack1("m0"))
      rescue ArgumentError
        raise SigningGateError, "NAMED FAILURE: the #{var} secret is not valid base64"
      end
      key_file.chmod(0o600)
      key_file
    end

    # The declared-arm gate (spec 09 §5b): the publish side declares
    # `pqc_signature` whenever TEBAKO_PQC_RELEASE_SIGNING_KEY is armed, so
    # the sign pass MUST serve the arm. Armed-but-cannot is a named failure
    # before anything is signed — never a classical-only ship.
    def assert_pqc_arm_served!(pqc_key_file, pqc_served)
      return if pqc_key_file.nil? || pqc_served

      raise SigningGateError,
            "NAMED FAILURE: TEBAKO_PQC_RELEASE_SIGNING_KEY is armed but this runner's tebako-pkg cannot " \
            "serve the pqc arm — a shard declaring pqc_signature must ship its .pqc.asc (spec 09 §5b)"
    end

    # Whether this runner's tebako-pkg serves the pqc arm with these keys:
    # a probe file signed through the exact flags the pass uses, and the
    # sidecar either appears or it does not. One extra tool invocation
    # per pass; it decides every target's treatment.
    def pqc_arm_served?(work, tool, key_file, pqc_key_file) # rubocop:disable Metrics/MethodLength
      probe_dir = work.join("pqc-probe")
      FileUtils.mkdir_p(probe_dir)
      probe = "probe.bin"
      File.write(probe_dir.join(probe), "tebako-release: the pqc arm probe\n")
      begin
        @executor.run(tool, "sign", "--key-file", key_file.to_s, "--pqc-key-file", pqc_key_file.to_s,
                      "--no-sums", probe, chdir: probe_dir.to_s)
      rescue SigningGateError => e
        # A tebako-pkg older than the dual-signature transition refuses
        # the FLAG by name — a tool-age fact, not a key problem: the arm
        # is not served (the caller says so once, classical-only). Any
        # other failure is real and stands.
        raise unless e.message.include?("unknown option: --pqc-key-file")
      end
      served = probe_dir.join("#{probe}.pqc.asc").exist?
      FileUtils.remove_entry(probe_dir)
      served
    end

    # The signing tool for this runner's platform, provenance-pinned: each
    # candidate is downloaded with its .sha256 sidecar and executed only when
    # the digest matches, then PROBED with the release key before it is
    # chosen. The v2.8.112 lesson: a tebako-pkg that cannot sign the org's
    # subkeys-only release key (`passphrase-missing`) must not stop every
    # factory publish — the probe skips it loudly and the walk continues to
    # the previous complete release. A pinned signer (signer_pin) is the
    # only candidate: no fallback, and its probe failure is a named failure.
    def fetch_verified_tool(work, key_file) # rubocop:disable Metrics/MethodLength
      @tried_signers = []
      tool_release_candidates.each do |release, tool_name|
        tool = download_verified_tool(work, release, tool_name)
        begin
          probe_signer(tool, key_file, work)
        rescue SignerProbeFailure => e
          skip_signer(tool_name, release, e)
          next
        end
        announce_fallback(@tried_release_tags.first, release.tag_name) if fallback?(release)
        puts "signing tool: #{tool_name} from #{release.tag_name}"
        return tool
      end
      raise_no_signer!
    end

    # One candidate's bytes, provenance-checked against the release's own
    # .sha256 sidecar. A digest disagreement is a hard provenance failure,
    # never a reason to walk on to another signer.
    def download_verified_tool(work, release, tool_name) # rubocop:disable Metrics/MethodLength
      tool_dir = work.join("tool")
      FileUtils.mkdir_p(tool_dir)
      @executor.run("gh", "release", "download", release.tag_name, "--repo", @config.tool_repo,
                    "--pattern", tool_name, "--pattern", "#{tool_name}.sha256",
                    "--dir", tool_dir.to_s, "--clobber")
      tool = tool_dir.join(tool_name)
      want = tool_dir.join("#{tool_name}.sha256").read.split.first
      actual = Digest::SHA256.file(tool).hexdigest
      unless want == actual
        raise SigningGateError,
              "NAMED FAILURE: the signing tool #{tool_name} failed its provenance check " \
              "(expected #{want}, got #{actual})"
      end

      tool.chmod(0o755)
      tool.to_s
    end

    # The one-line detached-sign probe the product's sign-release.sh runs
    # before it chooses a signer: a tiny file signed through the exact flags
    # the pass uses, with the same release key. Exit 0 AND the .asc must
    # both materialize; anything else is a signer that cannot sign. Keyless
    # mode carries no key to probe with.
    def probe_signer(tool, key_file, work) # rubocop:disable Metrics/MethodLength
      return if key_file.nil?

      probe_dir = work.join("signer-probe")
      FileUtils.mkdir_p(probe_dir)
      probe = "probe.txt"
      File.write(probe_dir.join(probe), "tebako signer probe\n")
      begin
        @executor.run(tool, "sign", "--key-file", key_file.to_s, "--no-sums", probe, chdir: probe_dir.to_s)
        return if probe_dir.join("#{probe}.asc").file?

        raise SignerProbeFailure, "the probe sign exited 0 but produced no #{probe}.asc"
      rescue SigningGateError => e
        raise SignerProbeFailure, e.message
      end
    ensure
      FileUtils.remove_entry(probe_dir) if probe_dir&.exist?
    end

    # A probed signer that cannot sign: a pinned signer fails named at once;
    # otherwise the skip is logged loudly and the walk continues.
    def skip_signer(tool_name, release, error)
      @tried_signers << "#{tool_name} from #{release.tag_name}: #{error.message}"
      if signer_pin
        raise SigningGateError,
              "NAMED FAILURE: the pinned signer #{tool_name} from #{release.tag_name} " \
              "(#{@signer_pin_source}=#{@signer_pin}) failed the signer probe — #{error.message}"
      end

      puts "skipping release #{release.tag_name}: #{tool_name} failed the signer probe — #{error.message}"
    end

    def fallback?(release)
      !signer_pin && release.tag_name != @tried_release_tags.first
    end

    # Every candidate is exhausted: with no candidate at all the missing
    # asset is named (the original failure); with probed candidates, EVERY
    # one is named with the engine's error beside it.
    def raise_no_signer!
      if @tried_signers.empty?
        raise SigningGateError,
              "NAMED FAILURE: no tebako-pkg #{tool_host_id} asset (+ .sha256) on any of the " \
              "latest #{@tried_release_tags.length} #{@config.tool_repo} release(s) " \
              "(#{@tried_release_tags.join(", ")})"
      end

      raise SigningGateError,
            "NAMED FAILURE: none of the #{@tried_signers.size} provenance-checked " \
            "#{@config.tool_repo} tebako-pkg #{tool_host_id} signer(s) could sign with the release key:\n" +
            @tried_signers.map { |detail| "  - #{detail}" }.join("\n")
    end

    # The explicit signer pin: TEBAKO_SIGNER_VERSION (a tamatebako/tebako
    # release tag or version: "2.8.111" / "v2.8.111"), else the factory
    # contract's `signer_version` field. A pin holds a known-good signer
    # without waiting for a product release.
    def signer_pin
      return @signer_pin if defined?(@signer_pin)

      raw, source = env_signer_pin
      raw, source = contract_signer_pin if raw.empty?
      @signer_pin = raw.empty? ? nil : normalize_signer_pin(raw, source)
    end

    def env_signer_pin
      [(@env["TEBAKO_SIGNER_VERSION"] || "").strip, "TEBAKO_SIGNER_VERSION"]
    end

    def contract_signer_pin
      path = @config.contract_yml
      return ["", nil] if path.nil? || !File.file?(path)

      data = YAML.load_file(path)
      value = data.is_a?(Hash) ? data["signer_version"] : nil
      [value.to_s.strip, "#{File.basename(path)} signer_version"]
    end

    def normalize_signer_pin(raw, source)
      tag = raw.start_with?("v") ? raw : "v#{raw}"
      unless tag.match?(/\Av\d+\.\d+\.\d+([-+][0-9A-Za-z.]+)?\z/)
        raise SigningGateError,
              "NAMED FAILURE: #{source}=#{raw.inspect} is not a tamatebako/tebako release tag or version " \
              "(expected e.g. 2.8.111 or v2.8.111)"
      end

      @signer_pin_source = source
      tag
    end

    # The signer candidates, lazily: the pinned release only, or the newest
    # release that CARRIES this host's tebako-pkg + .sha256 sidecar first,
    # then older releases newest→oldest. A release publishes its assets over
    # tens of minutes after its object appears, and the ruby factory's
    # v0.17.23 lost every macOS sign leg to exactly that window; the newest
    # release is tried first and costs what it always did, and only on a
    # miss does the walk list the recent releases (one small call). Drafts
    # are never a source.
    def tool_release_candidates # rubocop:disable Metrics/AbcSize, Metrics/MethodLength
      Enumerator.new do |yielder|
        @tried_release_tags = []
        if signer_pin
          release = pinned_signer_release(signer_pin)
          @tried_release_tags << release.tag_name
          yielder << [release, pinned_tool_asset_on(release)]
          next
        end
        latest = with_transient_retries("latest #{@config.tool_repo} release") do
          @client.latest_release(@config.tool_repo)
        end
        @tried_release_tags << latest.tag_name
        name = tool_asset_on(latest)
        yielder << [latest, name] if name
        older_tool_releases(latest.tag_name).each do |release|
          next if release.draft

          @tried_release_tags << release.tag_name
          name = tool_asset_on(release)
          yielder << [release, name] if name
        end
      end
    end

    def pinned_signer_release(tag) # rubocop:disable Metrics/MethodLength
      release = with_transient_retries("pinned signer release #{tag}") do
        @client.release_for_tag(@config.tool_repo, tag)
      end
      if release.draft
        raise SigningGateError,
              "NAMED FAILURE: the pinned signer release #{tag} is a draft — a draft is never a signing tool"
      end

      release
    rescue Octokit::NotFound
      raise SigningGateError,
            "NAMED FAILURE: the pinned signer release #{tag} was not found in #{@config.tool_repo} " \
            "(#{@signer_pin_source}=#{@signer_pin})"
    end

    def pinned_tool_asset_on(release)
      name = tool_asset_on(release)
      return name if name

      raise SigningGateError,
            "NAMED FAILURE: the pinned signer release #{release.tag_name} carries no tebako-pkg " \
            "#{tool_host_id} asset (+ .sha256) in #{@config.tool_repo} " \
            "(#{@signer_pin_source}=#{@signer_pin})"
    end

    # One stale target: the leg's own workspace bytes when they hash to the
    # release listing's digest, otherwise a digest-verified download; sign,
    # verify against the freshly registered key, then converge the .asc onto
    # the release. The digest is the no-fold rule's provenance: the signed
    # bytes are provably the bytes the release serves.
    def sign_one(work, key_file, tool, release, name, digest, existing_asc, # rubocop:disable Metrics/AbcSize, Metrics/ParameterLists, Metrics/MethodLength, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity
                 pqc_key_file = nil, existing_pqc_asc = nil)
      local = Pathname.new(local_packages_dir).join(name)
      target = if local.exist? && Digest::SHA256.file(local).hexdigest == digest
                 local
               else
                 download_served_bytes(work.join("assets"), name, digest)
               end
      dir = File.dirname(target.to_s)
      if keyless?
        keyless_sign(tool, name, dir)
      else
        sign_args = ["sign", "--key-file", key_file.to_s]
        sign_args.push("--pqc-key-file", pqc_key_file.to_s) if pqc_key_file
        sign_args.push("--no-sums", name)
        @executor.run(tool, *sign_args, chdir: dir)
      end
      verify_output = @executor.run(tool, "verify", name, chdir: dir)
      puts verify_output if keyless? && !verify_output.to_s.empty?
      asc_file = Pathname.new(File.join(dir, "#{name}.asc"))
      if keyless? && !asc_file.file?
        raise SigningGateError,
              "NAMED FAILURE: the keyless sign verb produced no #{name}.asc — the authority returned no " \
              "classical arm for #{name} (spec 09 §11.2)"
      end
      pqc_file = if keyless?
                   keyless_pqc_arm(name, dir)
                 elsif pqc_key_file
                   declare_pqc_arm!(name, dir)
                 end
      converge_asc(release, asc_file, existing_asc)
      push_oci_asc(name, digest, asc_file, pqc: false) if oci_bundle_target?(name)
      if pqc_file
        converge_asc(release, pqc_file, existing_pqc_asc)
        push_oci_asc(name, digest, pqc_file, pqc: true) if oci_bundle_target?(name)
      end
      if keyless?
        puts "#{name}: keyless-signed and converged (event=keyless-sign)#{" (both arms)" if pqc_file}"
      else
        puts "#{name}: signed and converged#{" (both arms)" if pqc_key_file}"
      end
    end

    # The keyless sign verb (spec 09 §11.8): the pinned tebako-pkg
    # `--keyless --authority <url> --audience <aud> --no-sums <name>` obtains
    # the job's GitHub Actions OIDC token, asks the authority for the arms
    # its policy allows, writes `<name>.asc` (/ `<name>.pqc.asc`), writes
    # the attestation aside as evidence and prints the summary; the leg
    # surfaces that output (the verified identity/attestation summary)
    # verbatim in the CI log. The unchanged `verify` and `.asc` convergence
    # steps follow for every returned arm.
    def keyless_sign(tool, name, dir)
      output = @executor.run(tool, "sign", "--keyless",
                             "--authority", signing_authority,
                             "--audience", signing_audience,
                             "--no-sums", name, chdir: dir)
      puts output unless output.to_s.empty?
    end

    # The pqc arm the authority returned for a keyless target (nil when its
    # policy granted classical only): the CLI wrote `<name>.pqc.asc` beside
    # the classical signature.
    def keyless_pqc_arm(name, dir)
      path = Pathname.new(File.join(dir, "#{name}.pqc.asc"))
      path.file? ? path : nil
    end

    # The declared pqc arm's sidecar: the probe promised the tool serves
    # it, so a missing `<name>.pqc.asc` fails named before anything
    # converges — a declared arm never ships missing (spec 09 §5b).
    def declare_pqc_arm!(name, dir)
      path = Pathname.new(File.join(dir, "#{name}.pqc.asc"))
      return path if path.file?

      raise SigningGateError,
            "NAMED FAILURE: the declared pqc arm produced no #{name}.pqc.asc — the pqc signature " \
            "did not materialize (spec 09 §5b)"
    end

    # The leg's signature artifacts that already stood on the release
    # (not stale this run) still ride the OCI sink (spec 38 §7's
    # signature sibling): the bundle targets only, read off the release.
    def push_oci_preexisting_signatures(work, targets, stale, assets)
      return unless oci_publisher.enabled?

      by_name = assets.to_h { |asset| [asset.name, asset] }
      targets.select { |name| oci_bundle_target?(name) && !stale.include?(name) }.each do |name|
        digest = listed_sha(by_name.fetch(name))
        fetch_oci_asc(work, name, digest, by_name["#{name}.asc"], pqc: false)
        fetch_oci_asc(work, name, digest, by_name["#{name}.pqc.asc"], pqc: true)
      end
    end

    def fetch_oci_asc(work, name, digest, asset, pqc:)
      return if asset.nil?

      dir = work.join("oci-asc")
      target = download_served_bytes(dir, asset.name, listed_sha(asset))
      push_oci_asc(name, digest, target, pqc: pqc)
    end

    # One signature sibling artifact to the OCI registry (spec 38 §3):
    # keyed by the signed bundle's digest, its layer bytes the `.asc` /
    # `.pqc.asc` document. Dormant unless OCI_REPO is configured.
    def push_oci_asc(name, digest, asc_file_or_bytes, pqc:) # rubocop:disable Metrics/MethodLength
      return unless oci_publisher.enabled?

      bytes = asc_file_or_bytes.is_a?(Pathname) ? File.binread(asc_file_or_bytes) : asc_file_or_bytes
      suffix = pqc ? ".pqc.asc" : ".asc"
      outcome = oci_publisher.push_signature(
        bundle_filename: name,
        signed_blob_hex: digest,
        asc_title: "#{name}#{suffix}",
        asc_bytes: bytes,
        keyid: oci_signing_keyid,
        pqc: pqc
      )
      if outcome.skipped
        puts "#{oci_publisher.repo}:#{outcome.tag} already names these bytes — the idempotent re-publish skip"
      else
        puts "Pushed OCI signature #{outcome.origin} (tag #{outcome.tag})"
      end
    end

    def oci_bundle_target?(name)
      name.end_with?(Bundler::BUNDLE_SUFFIX)
    end

    def oci_publisher
      @oci_publisher ||= Oci::Publisher.new(config: @config, env: @env)
    end

    def oci_signing_keyid
      @oci_signing_keyid ||= begin
        keyid = @env.fetch("TEBAKO_RELEASE_SIGNING_KEYID", "").strip
        unless keyid.match?(/\A[0-9a-f]{16}\z/)
          raise SigningGateError,
                "NAMED FAILURE: TEBAKO_RELEASE_SIGNING_KEYID must be the signer's 16-lowercase-hex PRIMARY " \
                "keyid (spec 09 §9), got #{keyid.inspect}"
        end
        keyid
      end
    end

    # A target's `suffix` sidecar is absent or older than the asset.
    def stale_signature?(by_name, name, suffix)
      sidecar = by_name["#{name}#{suffix}"]
      sidecar.nil? || sidecar.updated_at < by_name.fetch(name).updated_at
    end

    # The host's tebako-pkg asset name on `release`, when the release
    # carries it WITH its .sha256 sidecar (the provenance check's other
    # half); nil otherwise.
    def tool_asset_on(release)
      names = with_transient_retries("tool release assets on #{release.tag_name}") do
        @client.release_assets(release.url)
      end.map(&:name)
      name = names.find { |candidate| candidate.match?(tool_asset_pattern) }
      return nil unless name
      return nil unless names.include?("#{name}.sha256")

      name
    end

    def announce_fallback(latest_tag, chosen_tag)
      puts "#{latest_tag} carries no tebako-pkg #{tool_host_id} asset yet — taking " \
           "#{chosen_tag} (a release publishes its assets over tens of minutes; the " \
           "signer never depends on a half-published one)"
    end

    def older_tool_releases(latest_tag)
      releases = with_transient_retries("recent #{@config.tool_repo} releases") do
        @client.releases(@config.tool_repo, per_page: TOOL_RELEASE_LOOKBACK)
      end
      releases.reject { |release| release.tag_name == latest_tag }
    end

    # The backfill byte source: download the served asset and refuse to sign
    # anything but the listing's bytes. A digest mismatch after a successful
    # download is a hard provenance failure, never retried.
    def download_served_bytes(dir, name, digest)
      FileUtils.mkdir_p(dir)
      download_when_served(dir, name)
      target = dir.join(name)
      actual = Digest::SHA256.file(target).hexdigest
      return target if actual == digest

      raise SigningGateError,
            "NAMED FAILURE: refusing to sign bytes the release does not serve — " \
            "#{name} downloaded with sha256 #{actual}, the listing says #{digest}"
    end

    # The bounded re-ask for the young-release-object lag: the wordings
    # above retry; everything else raises at once.
    def download_when_served(dir, name)
      pauses = SERVED_BYTES_DELAYS.dup
      begin
        @executor.run("gh", "release", "download", @tag, "--repo", @config.repo,
                      "--pattern", name, "--dir", dir.to_s, "--clobber")
      rescue SigningGateError => e
        raise unless young_release_failure?(e) && (pause = pauses.shift)

        puts "#{name}: the release read path has not converged on the fresh object yet — re-asking in #{pause}s"
        sleep pause
        retry
      end
    end

    def young_release_failure?(error)
      YOUNG_RELEASE_WORDINGS.any? { |wording| error.message.include?(wording) }
    end

    # A tiny metadata upload, converged: replace whatever the name serves,
    # then poll until the served record's digest is our bytes. The poll
    # rides the SINGLE-ASSET endpoint (one request per cycle — never a
    # re-paginated listing: at catalog size the full listing is ~5 pages,
    # and ~90 legs polling it every cycle is what drained the shared
    # token's hourly budget mid-fleet, tebako-release#14). The held record
    # flows between cycles: the pass-start listing's stale record first,
    # then each upload's landed record.
    def converge_asc(release, asc_file, existing) # rubocop:disable Metrics/MethodLength
      sha = Digest::SHA256.file(asc_file).hexdigest
      asset = existing
      converged = false
      CONVERGENCE_DELAYS.each do |pause|
        converged, asset = converge_asc_cycle(release, asc_file, sha, asset)
        break if converged

        wait = Signer.jittered(pause)
        puts "#{asc_file.basename} has not converged on the release yet; cycling in #{wait.round}s"
        sleep wait
      end
      raise SigningGateError, "NAMED FAILURE: #{asc_file.basename} did not converge on #{@tag}" unless converged
    end

    # One convergence cycle: the held record already serving our bytes is
    # done; a stale record is deleted — its absence awaited on the same
    # single-asset endpoint before the re-upload (the delete-then-upload
    # class, tebako-release#12's wedge lesson) — and the upload's fresh
    # record feeds the next cycle's poll. A 422 mid-replace carrying
    # already_exists is the deletion-propagation race (or a concurrent
    # leg's landed upload): re-list ONCE to learn the conflicting record,
    # then ride it as not-yet-converged. Any other 422 is a validation
    # error, not the race — fail fast and named, never grind.
    # Returns [converged, record-to-hold].
    def converge_asc_cycle(release, asc_file, sha, asset) # rubocop:disable Metrics/MethodLength, Metrics/AbcSize, Metrics/CyclomaticComplexity
      name = asc_file.basename.to_s
      digest = asset && served_sha(asset, name)
      return [true, asset] if digest == sha

      asset = nil if asset && digest.nil? # the held record left the store — the name is free
      if asset
        with_transient_retries("delete #{name}") { @client.delete_release_asset(asset.id) }
        await_asc_absence(asset, name)
      end
      asset = with_transient_retries("upload #{name}") do
        @client.upload_asset(release.url, asc_file.to_s,
                             content_type: "text/plain",
                             name: name)
      end
      [false, asset]
    rescue Octokit::UnprocessableEntity => e
      unless e.message.include?("already_exists")
        raise SigningGateError,
              "NAMED FAILURE: the #{name} upload was rejected (#{e.message}) — not the deletion-propagation " \
              "race; refusing to grind on a validation error"
      end
      puts "#{name}: replace raced the 422 propagation window (#{e.class}) — cycling"
      [false, find_asc_asset(release, name)]
    end

    # The record's currently-served digest, read on the single-asset
    # endpoint; nil when the record is gone (our delete propagated, or it
    # never committed).
    def served_sha(asset, name)
      record = with_transient_retries("asset #{name} state") { @client.release_asset(asset.url) }
      listed_sha(record)
    rescue Octokit::NotFound
      nil
    end

    # The delete is visible only when the single-asset read 404s — the
    # listing flaps independently of the authoritative store (#12's night),
    # so the listing is never probed here. Over the deadline the leg fails
    # fast and named: a resumable red beats a job-timeout wedge.
    def await_asc_absence(asset, name) # rubocop:disable Metrics/MethodLength
      deadline = monotonic_now + DELETION_PROPAGATION_DEADLINE
      until asc_absent?(asset)
        if monotonic_now >= deadline
          raise SigningGateError,
                "NAMED FAILURE: the deletion of #{name} has not propagated within " \
                "#{DELETION_PROPAGATION_DEADLINE}s — the asset name stays 422-blocked server-side; " \
                "re-run the sign leg"
        end

        puts "Waiting for the deletion of #{name} to propagate..."
        sleep DELETION_PROPAGATION_POLL_INTERVAL
      end
      puts "#{name} left the listing; giving the name #{DELETION_PROPAGATION_GRACE}s to free up server-side"
      sleep DELETION_PROPAGATION_GRACE
    end

    def asc_absent?(asset)
      with_transient_retries("asset #{asset.id} existence") { @client.release_asset(asset.url) }
      false
    rescue Octokit::NotFound
      true
    end

    # The recovery read behind a raced 422: ONE re-listing to learn the
    # conflicting record (our own lagging delete or a concurrent leg's
    # landed upload) so the next cycle's poll rides the single-asset
    # endpoint again.
    def find_asc_asset(release, name)
      with_transient_retries("release assets") { @client.release_assets(release.url) }
        .find { |asset| asset.name == name }
    end

    # The coverage assertion, without a re-listing (tebako-release#3): a
    # target is covered when its .asc was already fresh at the pass-start
    # listing (not stale) or its upload was converged this pass — and
    # converge_asc proves convergence on the single-asset endpoint with
    # the served digest equal to our bytes, which is exactly the server
    # truth a fresh listing would re-read. The full listing at this point
    # cost ~5 pages per leg at catalog size with nothing to add: legs own
    # disjoint name sets (SIGN_ONLY_STEMS), so no other writer can touch
    # a name this pass covers. The computation stays: a target that is
    # neither fresh-at-start nor converged is a named failure, never a
    # quiet state.
    def assert_coverage!(targets, stale, converged)
      covered = (targets - stale) | converged
      missing = targets - covered
      return if missing.empty?

      raise SigningGateError,
            "NAMED FAILURE: #{missing.size} signature(s) missing on #{@tag}: #{missing.join(", ")}"
    end

    # The listing's digest field is "sha256:<hex>" when the API serves one.
    def listed_sha(asset)
      asset.digest.to_s.sub(/\Asha256:/, "")
    end

    # The default command seam: argv in, stdout out, named failure on a
    # non-zero exit. Specs inject a recording stand-in.
    class ShellExecutor
      # gh's release-asset edges are transient-prone under release-storm
      # load: the 5xx class and the intermediary 403 clear on a re-ask (the
      # 0.16.24 publish lost a signing leg to an HTTP 500 on a manifest
      # download — after every asset had already converged). Deterministic
      # failures (404s, auth, usage) raise at once. Bounded, with backoff.
      TRANSIENT = /HTTP 5\d\d|intermediary/i
      ATTEMPTS = 4

      def run(*argv, chdir: ".")
        attempts = 0
        loop do
          out, err, status = Open3.capture3(*argv, chdir: chdir)
          break out if status.success?

          unless err =~ TRANSIENT && (attempts += 1) < ATTEMPTS
            raise SigningGateError,
                  "NAMED FAILURE: `#{argv.join(" ")}` exited #{status.exitstatus}: #{err.strip}"
          end
          sleep(2**attempts)
        end
      end
    end
  end
end
