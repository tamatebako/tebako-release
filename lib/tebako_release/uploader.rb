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
require "json"
require "pathname"
require "stringio"
require "tmpdir"
require "yaml"

module TebakoRelease
  # Upload release manager for the tebako factory build workflows — the
  # ONE implementation every runtime factory consumes (spec 00 §10: the
  # machinery has exactly one owner; factories declare identity + policy
  # through TebakoRelease.configure and never carry a copy).
  #
  # Lifted from tebako-runtime-ruby's scripts/upload_release.rb, where
  # every convergence/retry rule below was earned against a named incident
  # (the comments carry the dates); the factory-specific seams — repo,
  # language version key/grammar, capability gates, DLL naming — flow
  # through the Config/Adapter.
  class Uploader # rubocop:disable Metrics/ClassLength
    # Every GitHub call below rides the shared convergence wrapper (quota
    # ride-outs, transient retries, the release-visibility and
    # deletion-propagation budgets; RateLimitBudgetExhausted and the
    # RATE_LIMIT_*/DELETION_PROPAGATION_* constants resolve from there).
    include Convergence

    # Named error (spec 00: named errors, never silent fallbacks): a release
    # asset's deletion did not stop the name from being listed within the
    # propagation deadline — the name stays 422-blocked server-side.
    class DeletionPropagationTimeout < StandardError; end

    # Named error (write-once invariant, the 2026-12 422 delete-propagation
    # wedge class): a payload asset name already exists on the release
    # (listed before this run's own upload attempts) with bytes that differ
    # from the local file. Deleting and re-uploading a pre-existing payload
    # can wedge the name server-side and destroys already-published bytes;
    # the operator must publish a new version/tag or use the publish
    # workflow's force_rebuild path (which recreates the release object
    # under the tag).
    class PayloadWriteOnceConflict < StandardError; end

    # The era-2 release card (spec 18 C2): every runtime package carries a
    # builder-emitted `<package>.contract.yaml` sidecar (contract_era,
    # image_layout, mount_root, built_from) that manifest_entry folds into
    # the manifest.json entry. A package without it — or one declaring an
    # era this pipeline does not speak — is refused by name (fail closed;
    # S11/S16): a manifest entry never goes out under-declared.
    CONTRACT_SIDECAR_SUFFIX = ".contract.yaml"
    CONTRACT_ERA = 2

    # Per-asset metadata, write-once, no shared name (the de-rendezvous —
    # spec 13 §2a): the release's asset listing IS the package index.
    # Every payload asset ships with a `<asset>.sha256` sidecar in the
    # store's trust-anchor shape (spec 00 §8: "<sha256>  <filename>\n"),
    # and every package with a `<stem>.manifest.json` shard carrying
    # exactly its manifest entry (on signing-enabled lines also declaring
    # each artifact's `signature` block — spec 09 §5 — and the additive
    # `pqc_signature` arm when the line is PQC-armed, spec 09 §5b). The leg that built
    # a package uploads its own assets and metadata and nothing else — the
    # monolithic manifest.json / SHA256SUMS.txt are NEVER release assets
    # (they are consumer-side derivations from the shards + the asset
    # listing), the release notes are written once at creation, and no
    # invocation ever read-modify-writes a name another leg owns (the
    # 2026-08-29 partial-merge + 422-wedge incident; the 2026-09-12
    # finalize wedge — same physics: aggregation forces mutation, mutation
    # forces delete-then-replace, replace is the wedge). BACKFILL_METADATA
    # is the one-shot migration that writes shards/sidecars onto a
    # pre-shard release.
    SHARD_SUFFIX = ".manifest.json"
    SIDECAR_SUFFIX = ".sha256"

    # The CycloneDX SBOM documents (tebako-runtime-ruby#389): the exe's
    # link-unit crate inventory (FLOWED verbatim from the pinned
    # tamatebako/tebako release by the build leg — SSOT, never
    # re-authored) and the env image's inventory (generated in-leg by
    # the pinned tebako CLI), staged beside the payloads as
    # `<served-exe-name>.cdx.json` / `<image>.cdx.json`. Derivable
    # metadata, never payload bytes.
    SBOM_SUFFIX = ".cdx.json"

    # Upload-sized request timeouts: the release assets are 50–200 MB and
    # the runner→uploads.github.com link has written slower than the
    # 60 s Faraday default twice in one publish day (the v0.16.3 gnu/musl
    # retries). Ten minutes of write patience; open/read ride along. The
    # retry budget above rides OUT the failures; this makes them rare.
    CLIENT_CONNECTION_OPTIONS = {
      request: { open_timeout: 30, timeout: 600, write_timeout: 600 }
    }.freeze

    def initialize(client: nil, config: nil, oci_publisher: nil)
      @config = config || TebakoRelease.config
      @oci_publisher = oci_publisher
      validate_environment
      # A fresh copy per client: Octokit/Faraday mutate the request options
      # mid-request ("can't modify frozen Hash" killed the musl publish).
      @client = client || Octokit::Client.new(access_token: ENV.fetch("GITHUB_TOKEN"), auto_paginate: true,
                                              connection_options: { request: CLIENT_CONNECTION_OPTIONS[:request].dup })
      @version = ENV.fetch("TEBAKO_VERSION")
      # The tag normally derives from the version; a line-shard
      # republication (the 1,000-asset cap) decouples them — names stay
      # version-branded, only the target tag moves.
      @tag = ENV.fetch("TEBAKO_RELEASE_TAG", "v#{@version}")
      @release_title = "#{@config.title_prefix} #{@tag}"
      @contract_version = load_contract_version
    end

    # Fail closed: a release whose manifest cannot name the runtime contract
    # version never ships (the bootstrap negotiates on this field).
    def load_contract_version
      data = YAML.load_file(@config.contract_yml)
      version = data.is_a?(Hash) ? data["contract_version"] : nil
      return version if version.is_a?(Integer) && version.positive?

      raise "#{@config.contract_yml} does not define a positive integer contract_version"
    end

    # One manifest entry per runtime PACKAGE (the executable). A sibling
    # filesystem image (<package>.tfs, item 30) is folded into the
    # package's entry as an additive `image` key -- top-level entries stay
    # one-per-package so existing consumers (which match on the language
    # version / platform / filename) are unaffected, and a .tfs file never
    # becomes a top-level entry of its own. The additive `contract_version`
    # key follows the same compat rule, and so does the windows runtime
    # DLL (<package>.dll) folded as `dll` with the PE name the store entry
    # materializes (`install_as`).
    # Bundle-era (spec 36 §3, `bundles:` given): the entry KEEPS the
    # per-member pins (exe sha256, the image/dll facet blocks — they pin
    # the UNPACKED members the store verifies post-unpack) and gains the
    # additive `bundle` block naming the one served payload asset.
    def build_manifest_entries(packages, bundles: {}) # rubocop:disable Metrics/AbcSize
      executables, images, dlls = partition_packages(packages)
      executables.sort_by { |package| package.basename.to_s }.map do |package|
        image = images.find { |candidate| candidate.basename.to_s == image_name_for(package) }
        dll = dlls.find { |candidate| candidate.basename.to_s == dll_name_for(package) }
        bundle = bundles[package_stem(package.basename.to_s)] unless bundles.empty?
        manifest_entry(package, image, dll, bundle: bundle)
      end
    end

    # Three-way split: executables (manifest entries of their own), the
    # .tfs filesystem images and the windows runtime DLLs (both facets of
    # their package's entry). A DLL never parses as an executable.
    def partition_packages(packages)
      dlls, rest = packages.partition { |package| dll_file?(package) }
      images, executables = rest.partition { |package| image_file?(package) }
      [executables, images, dlls]
    end

    # The byte-immutable keep machinery's previous-entry source,
    # shards-first (spec 13 §2a): the release's per-package shards ARE the
    # authority, and this invocation reads only the shards THIS leg's
    # expected matrix can name (an unscoped invocation — no matrix — reads
    # them all). A stem no shard covers falls back to the monolithic
    # manifest.json loudly (the pre-de-rendezvous migration window) —
    # never an error: a stem neither source covers simply has no previous
    # entry, and a first publish is exactly that.
    def previous_manifest_entries # rubocop:disable Metrics/MethodLength
      @previous_manifest_entries ||= begin
        release = find_release
        if release.nil?
          []
        else
          entries = relevant_shard_entries(release)
          entries.concat(monolith_fallback_entries(covered_stems(entries)))
          entries
        end
      rescue StandardError => e
        puts "::warning::could not read the release's previous entries (#{e.class}: #{e.message}) — merging nothing"
        []
      end
    end

    # This leg's shards, downloaded and symbolized. Scoped to the expected
    # matrix BEFORE downloading (the shard's stem is in its asset name);
    # an invocation without a matrix (ad-hoc) reads every shard.
    def relevant_shard_entries(release)
      assets = shard_assets(release)
      expected = expected_package_names
      unless expected.empty?
        assets = assets.select do |asset|
          expected.include?(asset.name.delete_suffix(SHARD_SUFFIX))
        end
      end
      assets.map { |asset| download_shard_entry(asset) }
    end

    # The migration window: a package stem no shard covers can still have
    # its previous entry in the monolithic manifest.json (the pre-shard
    # index — never written anymore, immutable forever). Scoped to this
    # invocation's expected matrix; an invocation WITHOUT a matrix covers
    # every shard-less monolith stem (the pre-de-rendezvous behavior).
    # Loud when used, never an error.
    def monolith_fallback_entries(shard_covered) # rubocop:disable Metrics/AbcSize, Metrics/MethodLength
      monolith = previous_monolith_entries.reject do |entry|
        shard_covered.include?(package_stem(entry[:filename].to_s))
      end
      return [] if monolith.empty?

      expected = expected_package_names
      found = expected.empty? ? monolith : monolith.select { |e| expected.include?(package_stem(e[:filename].to_s)) }
      return [] if found.empty?

      puts "::warning::#{found.size} package(s) carry no #{SHARD_SUFFIX} shard — reading their previous entries from " \
           "the monolithic manifest.json (the pre-de-rendezvous migration window): " \
           "#{found.map { |entry| entry[:filename] }.sort.join(", ")}"
      found
    end

    # The release's monolithic manifest.json, symbolized (entry[:image]
    # included), [] when absent/unreadable (a named warning, never a
    # crash — the completeness gate is the arbiter). The monolith is a
    # PRE-de-rendezvous artifact: two readers remain — the migration-window
    # fallback above and the BACKFILL_METADATA repair pass (its shard
    # source). Nothing ever writes it again (spec 13 §2a).
    def previous_monolith_entries
      @previous_monolith_entries ||= begin
        data = read_previous_manifest
        data.is_a?(Array) ? data.map { |entry| deep_symbolize(entry) } : []
      rescue StandardError => e
        puts "::warning::could not read the previous manifest.json (#{e.class}: #{e.message}) — merging nothing"
        []
      end
    end

    # The release's existing manifest.json as parsed JSON; nil when the tag
    # has no release or the release carries no manifest asset.
    def read_previous_manifest
      release = find_release
      asset = release && find_asset(release, "manifest.json")
      asset && with_transient_retries("previous manifest.json") { download_asset_json(asset) }
    end

    def deep_symbolize(value)
      case value
      when Hash then value.each_with_object({}) { |(k, v), acc| acc[k.to_sym] = deep_symbolize(v) }
      when Array then value.map { |item| deep_symbolize(item) }
      else value
      end
    end

    def download_asset_json(asset)
      JSON.parse(with_transient_retries("download #{asset.name}") { @client.get(asset.browser_download_url) }.to_s)
    end

    def expected_package_names # rubocop:disable Metrics/AbcSize, Metrics/MethodLength
      env_json, version_json = ENV.values_at("EXPECTED_ENV_MATRIX", @config.version_matrix_env)
      return [] unless env_json && version_json

      versions = @config.adapter.expected_versions(JSON.parse(version_json))
      JSON.parse(env_json).product(versions).filter_map do |env, version|
        next unless @config.adapter.capable_pair?(env["os"], env["arch"], version)

        platform = Platform.host_id_for(env["os"], env["arch"])
        "tebako-runtime-#{@version}-#{lang_infix}#{version}-#{platform}"
      end
    rescue JSON::ParserError => e
      puts "::warning::Could not compute expected package list: #{e.message}"
      []
    end

    # Metadata files always REPLACE on drift (payload assets never do):
    # unlike payload assets (byte-immutable per name), every metadata file
    # is DERIVABLE — a pure function of the packages' served bytes — so a
    # same-named metadata asset with different bytes is debris from an
    # interrupted publish, never a keep. Already-current metadata (the
    # listing's digest matches) is never re-uploaded.
    #
    # The metadata CONVERGENCE loop (2026-08-03, proven live): the release
    # backend's mutation propagation flaps over minutes — a deleted name
    # 422'd re-uploads for >25 min while replicas disagreed about the
    # listing. Each cycle: read-first (served bytes already ours → done),
    # delete when listed, wait for absence, upload with the short budget
    # (422s resolve by content inside perform_upload), then verify what the
    # edge serves. The loop repeats until the edge converges or the budget
    # runs out — a metadata rewrite never dies on the first bad cycle.
    # Since the de-rendezvous (spec 13 §2a) a leg rewrites only
    # its OWN packages' shards/sidecars — every name it touches is one it
    # owns, so a convergence grind can never rendezvous with another leg;
    # an incident night is an incident night, and the legs run concurrently.
    METADATA_CONVERGENCE_DELAYS = [5, 15, 30, 60, 120, 240, 480, 600, 600, 600].freeze

    # The TOTAL wall-clock bound on one replace (tebako-release#12): on a
    # pathological backend night a deleted name never frees and every
    # re-upload 422s — each cycle's delete-wait and backoff re-arm per
    # iteration, so without a deadline the loop grinds into the CI job
    # timeout (the 0.16.32 smoke burned both macos legs' full 60 minutes
    # on one shard). Fifteen minutes covers a healthy night's propagation
    # (the 0.16.8 wedge freed in ~15 s; 2026-08-03 took minutes); past it
    # the replace cannot land tonight and the named error says so — a fast
    # red leg is resumable for free, a job-timeout death is not.
    METADATA_CONVERGENCE_DEADLINE = 900

    def force_upload(release, file, delays: METADATA_CONVERGENCE_DELAYS) # rubocop:disable Metrics/AbcSize, Metrics/MethodLength
      filename = file.basename.to_s
      sha = Digest::SHA256.file(file).hexdigest
      deadline = monotonic_now + METADATA_CONVERGENCE_DEADLINE
      converged = false
      delays.each do |pause|
        converged = metadata_converged?(release, file, filename, sha)
        break if converged

        raise metadata_deadline_error(filename) if monotonic_now >= deadline

        puts "#{filename} has not converged on the release yet; cycling in #{pause}s"
        sleep [pause, deadline - monotonic_now].min
      end
      raise "could not converge #{filename} on the release within the metadata budget" unless converged
    end

    def metadata_deadline_error(filename)
      "could not converge #{filename} on the release within the #{METADATA_CONVERGENCE_DEADLINE}s " \
        "convergence deadline — the release backend is wedged on this name tonight (an unpropagated " \
        "delete holds it 422-blocked); re-run this leg, a healthy backend converges in one cycle"
    end

    # One convergence cycle: read-first (the edge already serves our bytes
    # → done), replace when listed, upload with the short budget (422s
    # resolve by content inside perform_upload), then verify what the edge
    # serves. true when the release serves our bytes.
    def metadata_converged?(release, file, filename, sha)
      return true if served_content_matches?(release, filename, sha)

      remove_existing_asset(release, filename) if find_asset(release, filename)
      begin
        perform_upload(release, file, filename, delays: [5, 10, 20], metadata: true)
      rescue Octokit::UnprocessableEntity
        # the name is still taken server-side; the next cycle re-reads
      end
      served_content_matches?(release, filename, sha)
    end

    # Does the release already hold these exact bytes? The listing's
    # server-computed digest is the authority (never edge-lagged); the
    # download-edge read is the fallback for digest-less listings (an
    # unreadable edge proves nothing → false → the mutation path runs).
    def served_content_matches?(release, filename, sha)
      digest = listed_digest(release, filename)
      unless digest.nil?
        matched = digest == sha
        if matched
          puts "#{filename} is already current on the release — canonical metadata unchanged — skipping refresh"
        end
        return matched
      end

      edge_content_matches?(filename, sha)
    end

    # The download-edge fallback for digest-less listings: an unreadable
    # edge proves nothing → false → the mutation path runs.
    def edge_content_matches?(filename, sha)
      served = safely_served_content(filename)
      return false if served.nil? || served.empty?

      if Digest::SHA256.hexdigest(served) == sha
        puts "#{filename} is already current on the release — canonical metadata unchanged — skipping refresh"
        true
      else
        false
      end
    end

    # The canonical download URL's currently-served bytes; nil when the edge
    # has no such asset. The download edge lags behind the API on mutations,
    # so this is a hint, never an authority — matching bytes are always a
    # correct accept (content is content); absent/stale bytes only mean
    # "take the mutation path".
    def served_content(filename)
      with_transient_retries("served bytes #{filename}") { @client.get(download_url(filename)) }.to_s
    rescue Octokit::NotFound
      nil
    end

    # served_content that never raises: an unreadable edge just means the
    # mutation path runs.
    def safely_served_content(filename)
      served_content(filename)
    rescue StandardError
      nil
    end

    def download_url(filename)
      "https://github.com/#{@config.repo}/releases/download/#{@tag}/#{filename}"
    end

    # The release notes are written ONCE at release creation and never
    # rewritten (spec 13 §2a — no shared mutable name; an asset-derived
    # body would be the retired finalize pass's read-modify-write in
    # disguise). They point at the per-package shards + sidecars (the
    # authority), the consumer-side index derivation, and the in-repo
    # registry — nothing in them enumerates the release's assets.
    def release_notes
      <<~BODY
        ## #{@config.title_prefix}

        Release version: #{@tag}

        Every runtime package (the interpreter executable + its `.tfs` env image + the
        windows runtime DLL) ships with its own metadata, written once by the build leg that
        produced it (spec 13 §2a): the `<asset>.sha256` sidecar next to every asset is the
        trust anchor (the tebako store's own sidecar shape, spec 00 §8), and the
        `<package>.manifest.json` shard next to every package carries exactly its
        release-index entry. On signing-enabled lines every served name also carries its
        own detached `.asc` (spec 09 §5).

        There is no monolithic `manifest.json` / `SHA256SUMS.txt` release asset: both are
        derivable conveniences, computed consumer-side from the shards + the asset listing.
        The machine-readable resolution index is the publishing repo's
        `tpkg-registry.yaml` (spec 04 §2).
      BODY
    end

    # The release is created by the FIRST leg that finds it missing — the
    # matrix legs of one publish run race here (spec 13 §2a's
    # de-rendezvous: no leg waits on another). The loser's create 422s on
    # the taken tag; it polls for the winner's release to become visible
    # and rides it (RELEASE_VISIBILITY_DELAYS — each poll rides the
    # wrapper, so a quota burst stretches the wait inside the call instead
    # of burning polls). Creation is write-once, never a wedge.
    def get_or_create_release # rubocop:disable Naming/AccessorMethodName
      puts "Looking for release with tag: #{@tag}"
      release = find_release
      return release if release

      canonicalize_created_release(create_release_race_safe)
    end

    # GitHub does not enforce tag_name uniqueness atomically: two
    # concurrent creates can BOTH commit (200, never the loser's 422), and
    # the tag then resolves to one object while the other — same
    # tag_name, different id — stays API-addressable. A leg holding that
    # ghost uploads to it, reports success, and its bytes are unreachable
    # (tebako-release#19: the v0.17.1 publish's seven arm64 assets, found
    # only because another leg's audit named them missing).
    #
    # So a create is never trusted on its own answer: the tag's own
    # resolution is re-read and adopted. The leg then uploads where
    # consumers look, and a duplicate is named with the remedy — it is
    # never deleted here (a delete is the owner's call, and the ghost can
    # only ever hold orphaned bytes).
    def canonicalize_created_release(created)
      canonical = await_tag_resolution
      return canonical if canonical.id == created.id

      puts "::warning::#{@tag} resolves to release #{canonical.id}, but this leg created #{created.id} — " \
           "a duplicate release object exists for the tag; uploading to #{canonical.id}. " \
           "Delete #{created.id} (it holds no reachable bytes)."
      canonical
    end

    # The tag's resolution, polled over the release-visibility budget: a
    # create that lands is not instantly readable by tag.
    def await_tag_resolution
      RELEASE_VISIBILITY_DELAYS.each do |pause|
        release = find_release
        return release if release

        sleep pause
      end
      raise "the release for #{@tag} was created but the tag does not resolve to any release — " \
            "the create's answer and the tag disagree; delete the stray release object and re-run this leg"
    end

    # A rescue clause's own exceptions never re-enter the sibling rescues —
    # the create's 422 handling lives in its own method. The POST itself
    # rides the wrapper: a quota response mid-fan-out (the 2026-10-03
    # fleet's terminal `POST /releases: 403`s) sleeps the window out, and
    # a timed-out create that LANDED server-side 422s the retry — the
    # race-safe poll below then rides the landed release, exactly the
    # lost-race shape.
    def create_release_race_safe # rubocop:disable Metrics/MethodLength
      puts "Creating new release for tag: #{@tag}"
      with_transient_retries("create release #{@tag}") do
        @client.create_release(@config.repo, @tag,
                               name: @release_title,
                               body: release_notes)
      end
    rescue Octokit::UnprocessableEntity
      # A concurrent leg won the create. Poll for its release to become
      # visible, then ride it — never re-attempt the create.
      RELEASE_VISIBILITY_DELAYS.each do |pause|
        sleep pause
        release = find_release
        return release if release
      end
      raise "the release for #{@tag} rejected the create (tag already exists) but never became visible — " \
            "another leg's creation is wedged; re-run this leg"
    end

    # The read-only lookup (the previous-entry reads + the audit read the
    # existing release): nil when the tag has no release, never creates one.
    def find_release
      with_transient_retries("release for tag #{@tag}") { @client.release_for_tag(@config.repo, @tag) }
    rescue Octokit::NotFound
      nil
    end

    def manifest_entry(package, image = nil, dll = nil, bundle: nil) # rubocop:disable Metrics/AbcSize, Metrics/MethodLength, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity
      runtime_version, platform = parse_package_filename(package.basename.to_s)
      contract = contract_sidecar(package)
      filename = package.basename.to_s
      sha256 = Digest::SHA256.file(package).hexdigest
      blksum = derive_blksum(image) if image
      register_current_shas(package, image, dll, bundle, blksum)
      {
        tebako_version: @version,
        contract_era: contract.fetch("contract_era"),
        contract_version: @contract_version,
        @config.version_key => runtime_version,
        platform: platform,
        filename: filename,
        sha256: sha256,
        size_bytes: package.size,
        mount_root: contract.fetch("mount_root"),
        image_layout: contract.fetch("image_layout"),
        built_from: contract.fetch("built_from")
      }.tap do |entry|
        # The additive abi line (spec 05 §5): the runtime's own platform
        # string, emitted by build_runtime as <package>.abi. Consumers that
        # predate the key ignore it (the compat window).
        sidecar = Pathname.new("#{package.sub(/\.exe\z/, "")}.abi")
        entry[:abi] = sidecar.read.strip if sidecar.file?
        # The additive capabilities line (versions catalog plan 04): display
        # metadata owned by the factory that compiled the runtime — never a
        # selector axis. Sourced from the factory's adapter (the same truth
        # its boot smoke asserts), so manifest and smoke can never disagree.
        entry[:capabilities] = @config.adapter.capabilities(version: runtime_version, platform_id: platform)
        entry[:image] = image_entry(image, blksum) if image
        entry[:dll] = dll_entry(dll, runtime_version, platform) if dll
        entry[:bundle] = bundle_entry(bundle) if bundle
        # Spec 36 §3's co-publish witness (runtime-manifest MINOR 2):
        # true declares the per-file assets are served standalone beside
        # the bundle — the lazy arm's gate on bundle-declaring shards
        # (spec 39 §7). Never emitted on bundle-only lines.
        entry[:per_file_assets] = true if bundle && copublish?
        # The additive SBOM pins (runtime-manifest MINOR 3,
        # tebako-runtime-ruby#389): present only when the build leg
        # staged the documents beside the payloads — a pre-SBOM shard
        # carries no block and keeps auditing green (the additive-key
        # compat rule). Set before declare_signatures: the served
        # documents join the every-served-name rule (spec 09 §5).
        sbom = sbom_entry(package, image)
        entry[:sbom] = sbom unless sbom.empty?
        declare_signatures(entry)
      end
    end

    # The additive bundle metadata (spec 36 §3): the ONE served payload
    # asset of a bundle-era leg. The entry's exe/image/dll pins stay —
    # they pin the unpacked members; this block names what the release
    # actually serves.
    def bundle_entry(bundle)
      {
        filename: bundle.basename.to_s,
        sha256: Digest::SHA256.file(bundle).hexdigest,
        size_bytes: bundle.size
      }
    end

    # The idempotent upload skip reads these (same name + same sha = kept):
    # the exe, its facets, the derived blksum sidecar (spec 39 §3), and the
    # bundle (spec 36's bundle-era asset).
    def register_current_shas(package, image, dll, bundle, blksum = nil) # rubocop:disable Metrics/AbcSize
      current_shas[package.basename.to_s] = Digest::SHA256.file(package).hexdigest
      current_shas[image_name_for(package)] = Digest::SHA256.file(image).hexdigest if image
      current_shas[dll_name_for(package)] = Digest::SHA256.file(dll).hexdigest if dll
      current_shas[bundle.basename.to_s] = Digest::SHA256.file(bundle).hexdigest if bundle
      current_shas[Blksum.sidecar_name(image)] = blksum.digest if blksum
    end

    # The spec 39 §3 derivation: the publisher authors the block-group
    # digest sidecar in-process from the staged image bytes (a pure
    # function of them — the same derivable-metadata class as the .sha256
    # sidecars), stages it BESIDE the image so the leg's attestation glob
    # (runtime-packages/*) covers it, and the entry's `image.blksum` block
    # pins the document's own sha256. support_file? keeps a staged sidecar
    # from classifying as a package on a re-run validation.
    def derive_blksum(image)
      blksum = Blksum.for_image(image)
      path = Pathname.new("#{image}#{Blksum::SIDECAR_SUFFIX}")
      path.write(blksum.render)
      staged_blksums[path.basename.to_s] = path
      blksum
    end

    # The derived sidecar paths this invocation staged, keyed by asset
    # name — the upload leg's source (entries are built before uploads in
    # every publish shape, so a declared sidecar is always staged).
    def staged_blksums
      @staged_blksums ||= {}
    end

    # The additive sbom block (runtime-manifest MINOR 3): {exe:, image:},
    # each facet present only when its document is staged beside the
    # payload. The exe document is the link unit's CycloneDX capture,
    # FLOWED verbatim from the pinned tamatebako/tebako release by the
    # build leg (SSOT — never re-authored here); the image document is
    # the env image's inventory, generated in-leg by the pinned tebako
    # CLI. Both are derivable documents over bytes the payloads already
    # pin — never payload bytes of their own.
    def sbom_entry(package, image)
      {}.tap do |sbom|
        exe_sbom = staged_sbom_for(package)
        sbom[:exe] = register_sbom(exe_sbom) if exe_sbom
        image_sbom = image && staged_sbom_for(image)
        sbom[:image] = register_sbom(image_sbom) if image_sbom
      end
    end

    # The staged CycloneDX document beside a payload artifact — one
    # grammar: the served artifact's name plus the suffix
    # (`<served-exe-name>.cdx.json`, `<image>.cdx.json`). nil when the
    # leg staged none (a pre-SBOM leg publishes exactly its previous
    # shape).
    def staged_sbom_for(artifact)
      path = Pathname.new("#{artifact}#{SBOM_SUFFIX}")
      path.file? ? path : nil
    end

    # The {filename, sha256} pin of a staged document, registered for
    # the upload lane (entries are built before uploads in every publish
    # shape, so a declared document is always staged).
    def register_sbom(path)
      staged_sboms[path.basename.to_s] = path
      { filename: path.basename.to_s, sha256: Digest::SHA256.file(path).hexdigest }
    end

    # The staged SBOM document paths this invocation registered, keyed
    # by asset name — the upload lane's source (mirrors staged_blksums).
    def staged_sboms
      @staged_sboms ||= {}
    end

    # Spec 13 §2a / spec 09 §5: on signing-enabled lines every artifact the
    # entry SERVES declares its own `signature` block — {keyid, asc}: the
    # signer's 16-lowercase-hex PRIMARY keyid (spec 09 §9) and the exact
    # `.asc` asset name within this release, declared by the factory and
    # flowed verbatim by consumers (never synthesized — the same SSOT rule
    # as `filename`). On a PQC-armed line (spec 09 §5b) the block gains
    # the additive `pqc_signature: {keyid, asc}` declaring the
    # `<name>.pqc.asc` arm. A declaration the in-leg sign pass does not
    # fulfill fails the leg (the signer asserts coverage), never ships.
    def declare_signatures(entry)
      return unless signing_enabled?

      keyid = signing_keyid
      pqc_keyid = pqc_signature_keyid
      declare_bundle_signature(entry, keyid, pqc_keyid) if entry[:bundle]
      # The SBOM documents are served standalone in BOTH eras (never
      # bundle members), so the every-served-name rule covers them even
      # on bundle-only lines.
      declare_sbom_signatures(entry, keyid, pqc_keyid)
      # Bundle-only lines serve no other payload asset — declaring the
      # members' .ascs there would be an invalid signing state (spec 09
      # §4). A co-published line (spec 36 §3, the shard's per_file_assets
      # witness) serves the members standalone, so the every-served-name
      # rule covers the exe/image/dll set again.
      return if entry[:bundle] && !entry[:per_file_assets]

      [entry, entry[:image], entry[:dll]].compact.each do |block|
        declare_artifact_signature(block, keyid, pqc_keyid)
      end
    end

    # One served name's declarations (spec 09 §5/§5b): the classical
    # `signature` block always, the additive `pqc_signature` block only on
    # a PQC-armed line. `asc` names the release asset verbatim (SSOT).
    def declare_artifact_signature(block, keyid, pqc_keyid)
      filename = block[:filename]
      block[:signature] = { keyid: keyid, asc: "#{filename}.asc" }
      return if pqc_keyid.nil?

      block[:pqc_signature] = { keyid: pqc_keyid, asc: "#{filename}.pqc.asc" }
    end

    # Bundle-era (spec 36 §3): the bundle's own signature declaration.
    # On bundle-only lines it is the ONLY payload signature — three
    # signatures per leg (bundle, its sidecar, the shard); co-published
    # lines add the per-file declarations on top (declare_signatures).
    def declare_bundle_signature(entry, keyid, pqc_keyid)
      declare_artifact_signature(entry[:bundle], keyid, pqc_keyid)
    end

    # The declared SBOM documents' signature declarations
    # (runtime-manifest MINOR 3): each signs as its own served name.
    def declare_sbom_signatures(entry, keyid, pqc_keyid)
      (entry[:sbom] || {}).each_value do |block|
        declare_artifact_signature(block, keyid, pqc_keyid)
      end
    end

    # The signing arm (spec 09 §5's house style): TEBAKO_RELEASE_SIGNING_ENABLED=true
    # marks the line signing-enabled — the publish declares the signature
    # blocks and the leg's sign pass produces the `.asc` assets.
    def signing_enabled?
      ENV["TEBAKO_RELEASE_SIGNING_ENABLED"] == "true"
    end

    # The PQC arm is armed by the same gate the signer uses (spec 09 §5b):
    # a non-empty TEBAKO_PQC_RELEASE_SIGNING_KEY. Unset, the shard declares
    # no pqc_signature block and the wire form is the classical one.
    def pqc_signing_armed?
      !ENV.fetch("TEBAKO_PQC_RELEASE_SIGNING_KEY", "").strip.empty?
    end

    # The declared keyid: the signer's PRIMARY keyid, 16 lowercase hex —
    # validated, never guessed (a malformed keyid in a shard is an invalid
    # signing state shipped).
    def signing_keyid
      keyid = ENV.fetch("TEBAKO_RELEASE_SIGNING_KEYID", "").strip
      return keyid if keyid.match?(/\A[0-9a-f]{16}\z/)

      raise "TEBAKO_RELEASE_SIGNING_KEYID must be the signer's 16-lowercase-hex PRIMARY keyid " \
            "(spec 09 §9), got #{keyid.inspect}"
    end

    # The pqc_signature.keyid: TEBAKO_PQC_RELEASE_SIGNING_KEYID when set
    # (spec 09 §5b's dual-signature transition — the anchor's own primary),
    # else the classical keyid (the same-primary rule for a dual-mode key —
    # spec 09 §2/§5b). nil = the PQC arm is not armed.
    def pqc_signature_keyid
      return nil unless pqc_signing_armed?

      override = ENV.fetch("TEBAKO_PQC_RELEASE_SIGNING_KEYID", "").strip
      return signing_keyid if override.empty?
      return override if override.match?(/\A[0-9a-f]{16}\z/)

      raise "TEBAKO_PQC_RELEASE_SIGNING_KEYID must be the signer's 16-lowercase-hex PRIMARY keyid " \
            "(spec 09 §9), got #{override.inspect}"
    end

    def current_shas
      @current_shas ||= {}
    end

    # The package's builder-emitted contract sidecar (the era-2 release
    # card's provenance half), fail-closed: a missing file, missing keys,
    # or a declared era this pipeline does not speak are named refusals —
    # never a silently under-declared manifest entry (spec 18 C2/S11/S16).
    def contract_sidecar(package) # rubocop:disable Metrics/AbcSize, Metrics/MethodLength
      path = Pathname.new("#{package.sub(/\.exe\z/, "")}#{CONTRACT_SIDECAR_SUFFIX}")
      unless path.file?
        raise "runtime package #{package.basename} carries no #{CONTRACT_SIDECAR_SUFFIX} contract sidecar — " \
              "it was built by a pre-era factory; rebuild it with the current #{@config.repo} (spec 18 C2)"
      end

      data = YAML.load_file(path)
      data = nil unless data.is_a?(Hash)
      missing = %w[contract_era mount_root image_layout built_from] - (data || {}).keys
      unless missing.empty?
        raise "contract sidecar #{path.basename} is missing #{missing.join(", ")} — " \
              "rebuild the package with the current #{@config.repo} (spec 18 C2)"
      end

      era = data.fetch("contract_era")
      unless era == CONTRACT_ERA
        raise "contract sidecar #{path.basename} declares contract_era #{era.inspect} but this release pipeline " \
              "speaks #{CONTRACT_ERA} — upgrade #{@config.repo}"
      end

      data
    end

    # The additive image metadata: name, sha256, size (consumers ignoring the
    # `image` key keep working; item 30's compat rule) — plus the additive
    # `blksum` pin (spec 39 §3: {filename, sha256} of the derived block-group
    # digest sidecar; consumers that predate the key ignore it, and the
    # loader's lazy arm falls back to eager loudly when it is absent).
    def image_entry(image, blksum)
      {
        filename: image.basename.to_s,
        sha256: Digest::SHA256.file(image).hexdigest,
        size_bytes: image.size,
        blksum: {
          filename: Blksum.sidecar_name(image),
          sha256: blksum.digest
        }
      }
    end

    # The additive runtime-DLL metadata (windows): the asset rides under
    # the package's unique name; `install_as` is the PE name the store
    # entry materializes next to the exe so the exe's imports resolve (the
    # single owner of that name is the factory's version model, behind the
    # adapter — consumers ignore the `dll` key in the compat window).
    def dll_entry(dll, runtime_version, host_id)
      {
        filename: dll.basename.to_s,
        install_as: @config.adapter.dll_install_name(runtime_version, host_id),
        sha256: Digest::SHA256.file(dll).hexdigest,
        size_bytes: dll.size
      }
    end

    def image_file?(package)
      package.basename.to_s.end_with?(".tfs")
    end

    def dll_file?(package)
      package.basename.to_s.end_with?(".dll")
    end

    def image_name_for(package)
      "#{package.basename.to_s.sub(/\.exe\z/, "")}.tfs"
    end

    def dll_name_for(package)
      "#{package.basename.to_s.sub(/\.exe\z/, "")}.dll"
    end

    # The language infix of the package-name grammar: "ruby-" on
    # post-#716 publishes, empty on the pre-#716 spelling.
    def lang_infix
      name = @config.adapter.lang_name
      name.nil? || name.empty? ? "" : "#{name}-"
    end

    # The dual-era package-name parse (tebako#716): the pre-#716 spelling
    # is `tebako-runtime-<ver>-<lv>-<triplet>`; the post-#716 spelling
    # inserts the factory's language segment. A present segment that
    # disagrees with the adapter's lang_name is a foreign file, never
    # this factory's package.
    def parse_package_filename(filename)
      grammar = @config.adapter.version_grammar_source
      pattern = /\Atebako-runtime-#{Regexp.escape(@version)}-(?:([a-z0-9]+)-)?(#{grammar})-(.+?)(?:\.exe)?\z/
      match = pattern.match(filename)
      return warn_unparseable_name(filename) unless match
      return [match[2], match[3]] unless foreign_lang_segment?(match[1])

      warn_foreign_segment(filename, match[1])
    end

    # The optional language capture vs the adapter's declaration.
    def foreign_lang_segment?(lang)
      lang && @config.adapter.lang_name && lang != @config.adapter.lang_name
    end

    def warn_unparseable_name(filename)
      puts "::warning::Cannot infer version/platform from package filename: #{filename}"
      [nil, nil]
    end

    def warn_foreign_segment(filename, lang)
      puts "::warning::package filename carries a foreign language segment " \
           "(#{lang}, this factory is #{@config.adapter.lang_name}): #{filename}"
      [nil, nil]
    end

    # The upload retry budget: escalating delays, ~4.5 minutes of patience.
    # Flat 5 s retries cannot ride out the release backend's propagation
    # lag (observed 2026-08-03: the upload validator 422d a name for
    # minutes after the delete committed on the primary).
    UPLOAD_RETRY_DELAYS = [5, 10, 20, 40, 80, 120].freeze

    # The per-asset wall-clock cap: one wedged asset must never consume the
    # whole job. On the 2026-08-20 publish a single wedged exe/.tfs pair
    # burned the full 150-minute step timeout across the per-platform
    # invocations — every retry cycle's delete-wait and backoff re-armed
    # with no overall bound. The cap is checked BETWEEN attempts: an
    # in-flight POST (a healthy 200 MB upload can legitimately write for
    # minutes against the 600 s request timeout) is never cut off.
    PER_ASSET_UPLOAD_BUDGET = 300

    # The write-once invariant (2026-12 422 replace wedge): a payload asset
    # listed before this run's own upload attempts is NEVER delete-replaced
    # when its bytes differ — perform_upload raises PayloadWriteOnceConflict
    # before attempting the POST. The recovery delete stays for conflicts
    # created by this run's own interrupted POST (the asset is absent from
    # the start snapshot), and the metadata lane (metadata: true) keeps its
    # derivable replace behavior.
    def perform_upload(release, package, filename, delays: UPLOAD_RETRY_DELAYS.dup, # rubocop:disable Metrics/AbcSize, Metrics/MethodLength, Metrics/ParameterLists
                       budget: PER_ASSET_UPLOAD_BUDGET, metadata: false)
      verify_payload_write_once!(release, package, filename) unless metadata
      deadline = monotonic_now + budget
      loop do
        puts "Uploading #{filename}"
        begin
          upload_once(release, package, filename)
          return
        rescue Octokit::UnprocessableEntity, *TRANSIENT_ERRORS => e
          # A 422 means the asset name is taken. Two distinct causes: the
          # eventual-consistency race after a same-name delete (the
          # content-changed recovery paths), or a previous attempt's
          # POST that timed out but LANDED server-side — the retry then 422s
          # (the v0.16.1 publish died on exactly this). Resolve by content,
          # first: a name-only check would misread the delete-race, where
          # the STALE asset is still listed.
          return if landed_duplicate?(release, filename, package, e)

          # A 422 whose landed bytes DISAGREE with ours is a partial from
          # this run's own timed-out POST (the asset was not in the start
          # snapshot) or a metadata-lane replace: retrying the POST blindly
          # can never win — delete the conflict so the retry lands (the
          # v0.16.3 publish exhausted its budget exactly here). A
          # pre-existing PAYLOAD asset never reaches the delete: the
          # write-once guard refuses it by name.
          if e.is_a?(Octokit::UnprocessableEntity)
            delete_conflicting_asset(release, filename, package: package, metadata: metadata)
          end

          delay = delays.shift
          raise if delay.nil?

          if monotonic_now >= deadline
            puts "#{filename}: the per-asset upload budget (#{budget}s) is exhausted — " \
                 "the replace cannot land tonight"
            raise
          end

          backoff(e, filename, delay)
        end
      end
    end

    # Remove the same-name asset whose content disagrees with ours: this
    # run's own interrupted partial upload (absent from the start snapshot)
    # or a metadata-lane stale asset. A pre-existing payload asset is never
    # deleted — guard_payload_write_once! raises when the bytes differ and
    # leaves an unprovable digest alone. No listed asset means our own
    # delete already left the listing — yet the POST 422'd already_exists:
    # the name stays blocked on the upload validator's lagging replica past
    # the listing's truth (the 0.16.8 wedge — the name freed ~15 s after the
    # absence showed). Re-run the delete+poll cycle once more: the delete is
    # a no-op and the poll is trivially green, so the operative half is the
    # post-absence grace — then the retry's POST lands.
    def delete_conflicting_asset(release, filename, package: nil, metadata: false)
      asset = conflict_asset(release, filename, metadata)
      if asset.nil?
        name_release_grace(filename)
        return
      end

      guard_payload_write_once!(release, filename, package) if !metadata && pre_existing_asset?(filename)

      puts "#{filename}: the landed asset's content disagrees — " \
           "deleting the own-run partial/stale asset before the retry"
      delete_asset_and_wait(release, filename, asset)
    end

    # Resolve the conflicting asset; a 422 for a name the memo does not list
    # can mean this run's own interrupted POST landed server-side after the
    # start snapshot — re-list once to see it (the snapshot is never
    # overwritten, so it stays classified as this run's own conflict).
    def conflict_asset(release, filename, metadata)
      asset = find_asset(release, filename)
      return asset unless asset.nil? && !metadata && initial_asset_snapshot[filename].nil?

      refresh_assets(release)
      find_asset(release, filename)
    end

    def delete_asset_and_wait(release, filename, asset)
      with_transient_retries("delete #{filename}") { @client.delete_release_asset(asset.id) }
      drop_asset_from_memo(asset.id) # the deleted asset leaves the listing
      # The name stays 422-blocked until the delete propagates — poll for
      # the absence so the retry's POST actually lands (the v0.16.3 gnu
      # publish looped blind POSTs into the held name).
      wait_for_absence_best_effort(release, filename, asset)
    end

    # A pre-existing payload asset (in the start snapshot, and not an
    # uncommitted "starter" stub) is never deleted: verify_payload_write_once!
    # raises when its bytes differ, and an unreadable/unprovable digest
    # leaves it alone (fail conservative — let the retry budget end the
    # attempt rather than risk the write-once name).
    def guard_payload_write_once!(release, filename, package)
      verify_payload_write_once!(release, package, filename)
      puts "::warning::#{filename} is a pre-existing payload asset — refusing to delete it"
      nil
    end

    def pre_existing_asset?(filename)
      snapshot = initial_asset_snapshot[filename]
      !snapshot.nil? && snapshot[:state] != "starter"
    end

    # The start-of-run snapshot: every asset the release listed before this
    # run's own upload attempts, with its listing digest and commit state.
    # Captured once, on the first listing fetch (all_assets is memoized,
    # and our own mutations update the memo in place — never the snapshot).
    # An asset absent from this snapshot is this run's own creation (a
    # timed-out POST that landed) and remains recoverable.
    def initial_asset_snapshot
      @initial_asset_snapshot || {}
    end

    def capture_initial_assets(assets)
      return unless @initial_asset_snapshot.nil?

      @initial_asset_snapshot = assets.to_h do |asset|
        [asset.name, { id: asset.id, digest: asset_digest(asset),
                       state: asset.respond_to?(:state) ? asset.state : nil }]
      end
    end

    def verify_payload_write_once!(release, package, filename)
      return if package.nil?

      all_assets(release)
      snapshot = initial_asset_snapshot[filename]
      return if snapshot.nil? || snapshot[:state] == "starter"

      local = Digest::SHA256.file(package).hexdigest
      listed = snapshot[:digest] || resolve_pre_existing_digest(release, filename)
      return if listed.nil? || listed == local

      raise_payload_write_once_conflict!(filename, listed, local)
    end

    def resolve_pre_existing_digest(release, filename)
      digest = listed_digest(release, filename)
      return digest if digest

      asset = find_asset(release, filename)
      return nil unless asset&.browser_download_url

      content = with_transient_retries("download #{filename}") { @client.get(asset.browser_download_url) }.to_s
      content.empty? ? nil : Digest::SHA256.hexdigest(content)
    rescue StandardError
      nil
    end

    def raise_payload_write_once_conflict!(filename, listed, local)
      raise PayloadWriteOnceConflict,
            "#{filename} is already published on release #{@tag} with different bytes " \
            "(listed sha256 #{listed || "unknown"}, local sha256 #{local}) — payload assets are " \
            "write-once per name; refusing to delete-replace a pre-existing payload asset. " \
            "Use a new version/tag, or the publish workflow's force_rebuild path " \
            "(which recreates the release object under the tag)."
    end

    # Did an earlier attempt's POST land despite the error? Accepts (loudly)
    # only when the landed asset's content matches ours byte-for-byte.
    def landed_duplicate?(release, filename, package, error)
      return false unless error.is_a?(Octokit::UnprocessableEntity)
      return false unless landed_with_same_content?(release, filename, package)

      puts "#{filename} is already on the release with matching content (a timed-out attempt landed it)"
      true
    end

    # Truthful by content: the landed asset's sha256 vs the local file's.
    # The API listing's digest is the authority (the download edge lags
    # behind mutations — it served a deleted partial for hours on the
    # v0.16.3 publish, and a stale read must never delete a good upload);
    # the byte read is only the pre-digest fallback. Anything unreadable
    # proves nothing: treat as not landed and keep backing off.
    def landed_with_same_content?(release, filename, package)
      sha = Digest::SHA256.file(package).hexdigest
      digest = listed_digest(release, filename)
      return digest == sha unless digest.nil?

      landed = landed_content(release, filename)
      return false if landed.nil? || landed.empty?

      Digest::SHA256.hexdigest(landed) == sha
    rescue StandardError
      false
    end

    # The API listing's server-computed sha256 (the asset `digest` field) —
    # the authority that never lags the way the download edge does. nil
    # when the listing carries no digest (a pre-digest API or a fake).
    def listed_digest(release, filename)
      asset = find_asset(release, filename)
      asset && asset_digest(asset)
    end

    def asset_digest(asset)
      digest = asset.respond_to?(:digest) ? asset.digest : nil
      digest&.start_with?("sha256:") ? digest.delete_prefix("sha256:") : nil
    end

    def landed_content(release, filename)
      asset = find_asset(release, filename)
      return with_transient_retries("download #{filename}") { @client.get(asset.browser_download_url) }.to_s if asset

      served_content(filename)
    rescue Octokit::NotFound
      served_content(filename)
    end

    def backoff(error, filename, delay)
      puts "#{error.class} uploading #{filename}; retrying in #{delay}s"
      sleep delay
    end

    # The POST rides rate-limit windows out like every other call; its
    # TRANSIENT retries (transport drops included — octokit's internal
    # release GET inside upload_asset died to a stale-keep-alive SSL EOF on
    # 2026-08-30) stay with perform_upload (escalating delays, 422-by-content
    # resolution, the per-asset budget) — ONE retry layer, not two.
    def upload_once(release, package, filename)
      asset = with_rate_limit_rideout("upload #{filename}") do
        @client.upload_asset(release.url, package.to_s,
                             content_type: "application/octet-stream",
                             name: filename)
      end
      record_asset_upload(asset) # the landed asset joins the listing
    end

    def process_release
      return audit_release if audit_only?
      return backfill_release if backfill_only?

      validate_oci_policy!
      release = get_or_create_release
      puts "Working with release ID: #{release.id}"

      packages = validate_packages_directory
      report_missing_packages(packages)
      process_era_release(release, packages)
      # The leg signs AFTER its own publish (the .asc assets land in the
      # same leg — spec 13 §2a), so the publish-time gate cannot require
      # them; the coordinator's release-job audit does.
      verify_completeness(release)
      publish_oci(release)
    end

    # The era branch (spec 36): the bundle shape publishes each package's
    # ONE bundle then its metadata; the per-file shape publishes the
    # enumeration. Entries are built BEFORE uploads either way — the
    # sha256s they compute feed the idempotent upload skip (same name +
    # same sha = no re-upload). This leg's entries only — nothing merges.
    def process_era_release(release, packages)
      return process_bundle_release(release, packages) if bundle_publish?

      entries = build_manifest_entries(packages)
      publish_release(release, packages, entries)
    end

    # Spec 36's publish shape: build each package's bundle FIRST (its sha
    # feeds the entry's bundle block and the idempotent skip), upload the
    # bundles as the legs' only payload assets, then the metadata (shard
    # with the bundle block + the bundle's sidecar). The member files
    # themselves never become release assets — the bundle is the unit —
    # UNLESS the factory co-publishes (spec 36 §3): then the members are
    # standalone served names beside the bundle (the lazy arm
    # range-fetches the image), still ahead of the shard that witnesses
    # them (a witnessed shard without its assets is the invalid publish).
    def process_bundle_release(release, packages)
      bundles = build_bundles(packages)
      entries = build_manifest_entries(packages, bundles: bundles)
      bundles.each_value { |bundle| upload_package(release, bundle) }
      packages.each { |package| upload_package(release, package) } if copublish?
      upload_blksum_sidecars(release, entries)
      upload_sbom_documents(release, entries)
      entries.each { |entry| ensure_package_metadata(release, entry) }
      record_oci_bundles(bundles, entries)
      print_settled_summary
    end

    # One bundle per executable, built into a dot-subdir of runtime-packages
    # (the packages glob never descends into it — a bundle is never mistaken
    # for a staged package on a later validation). Keyed by package stem.
    def build_bundles(packages)
      executables, images, dlls = partition_packages(packages)
      dir = Pathname.new("runtime-packages/.bundles").tap(&:mkpath)
      executables.sort_by { |package| package.basename.to_s }.to_h do |package|
        [package_stem(package.basename.to_s), build_bundle(dir, package, images, dlls)]
      end
    end

    # One package's bundle.
    def build_bundle(dir, package, images, dlls)
      dll = dlls.find { |candidate| candidate.basename.to_s == dll_name_for(package) }
      Bundler.new.build(dir, package_stem(package.basename.to_s),
                        exe: package, image: bundle_image!(package, images), dlls: Array(dll))
    end

    # A bundle without its env image is not a runtime (spec 36 §2): the
    # per-file shape tolerates the gap so the completeness gate can name it
    # at the end; the bundle cannot — fail here naming it.
    def bundle_image!(package, images)
      image = images.find { |candidate| candidate.basename.to_s == image_name_for(package) }
      return image if image

      raise Error, "runtime package #{package.basename} has no env image (#{image_name_for(package)}) — " \
                   "a bundle cannot ship without it (spec 36 §2)"
    end

    # Spec 36's era gate, factory-declared through the adapter (never an
    # env knob — the publish shape is the factory's policy, spec 00 §10).
    def bundle_publish?
      @config.adapter.bundle_publish?
    end

    # Spec 36 §3's co-publish mode: a bundle-era line that ALSO serves
    # the per-file assets as standalone release assets (the lazy arm's
    # serving requirement — spec 39 §7). Factory-declared through the
    # adapter, like the era.
    def copublish?
      bundle_publish? && @config.adapter.per_file_alongside_bundle?
    end

    # AUDIT_ONLY (the coordinator's release job / a publish dry run):
    # strictly read-only — finds the release (never creates one), needs no
    # local packages, uploads nothing, touches no notes; the release's
    # assets are verified against the expected matrix. The release IS the
    # truth. On signing-enabled lines the audit also requires every served
    # name's `.asc` (spec 09 §5's no-fold rule).
    def audit_release
      release = find_release
      raise "AUDIT: no release found for tag #{@tag} — nothing to audit" unless release

      puts "Working with release ID: #{release.id} (AUDIT mode: no uploads, no notes)"
      verify_completeness(release, require_signatures: signing_enabled?)
      nil
    end

    # A leg's publish writes ONLY names this leg owns (the de-rendezvous —
    # spec 13 §2a): the payload assets (byte-immutable per name,
    # absolutely) and each package's own metadata — its
    # `<asset>.sha256` sidecars and its `<stem>.manifest.json` shard. No
    # shared file exists: the monoliths are consumer-side derivations and
    # the release notes are written once at creation.
    def publish_release(release, packages, entries)
      packages.each { |package| upload_package(release, package) }
      upload_blksum_sidecars(release, entries)
      upload_sbom_documents(release, entries)
      entries.each { |entry| ensure_package_metadata(release, entry) }
      print_settled_summary
    end

    # The spec 39 §3 sidecars ride along in BOTH publish eras as STANDALONE
    # assets — never bundle members: the lazy resolver fetches the sidecar
    # with a plain GET against its own release-asset URL
    # (`{dir_url}/{image.blksum.filename}`), in the bundle era too. Derived
    # at entry-build time and staged beside the images; uploaded before the
    # metadata so the shard that pins them never precedes them.
    def upload_blksum_sidecars(release, entries)
      entries.each do |entry|
        name = entry.dig(:image, :blksum, :filename)
        next unless name

        path = staged_blksums[name]
        unless path
          raise Error, "the blksum sidecar #{name} was declared but never staged — " \
                       "the derivation runs at entry-build time; this is a machinery bug"
        end

        upload_package(release, path)
      end
    end

    # The SBOM documents (runtime-manifest MINOR 3) ride along in BOTH
    # publish eras as STANDALONE assets — never bundle members — exactly
    # like the blksum sidecars; unlike them they ride the METADATA
    # replace lane (ensure_metadata_asset): an SBOM is a derivable
    # document, and a re-run that re-derives one over unchanged payload
    # bytes (a generator bump) must converge the served document — the
    # byte-immutable payload keep would pin an SBOM describing stale
    # bytes. Uploaded before the metadata so the shard that pins a name
    # never precedes the asset. A settled package is SKIPPED: its fresh
    # documents describe bytes that did not land, and its shard reverts
    # to the previous entry — which drops the fresh sbom block for a
    # pre-SBOM previous (byte-truthful: never pin, never serve, a
    # document the served bytes are not described by).
    def upload_sbom_documents(release, entries)
      entries.each do |entry|
        next if settled?(entry[:filename])

        sbom_filenames(entry).each do |name|
          ensure_metadata_asset(release, name, staged_sbom(name).binread)
        end
      end
    end

    # The staged path of a declared SBOM document — declared implies
    # staged (registration happens at entry-build time, before any
    # upload), so a miss is a machinery bug, named.
    def staged_sbom(name)
      path = staged_sboms[name]
      return path if path

      raise Error, "the SBOM document #{name} was declared but never staged — " \
                   "the build leg stages it beside the payload; this is a machinery bug"
    end

    # The SBOM asset names an entry declares (the additive sbom block's
    # values; symbol-keyed — fresh entries and deep-symbolized previous
    # ones alike).
    def sbom_filenames(entry)
      (entry[:sbom] || {}).values.map { |block| block[:filename] }
    end

    # The package's metadata assets, byte-truthful for the SERVED bytes: a
    # settled package (the byte-immutable keep, or a wedged recovery
    # replace) publishes the PREVIOUS entry's shard and sidecars — the
    # metadata describes what the release serves, never the fresh bytes
    # that did not land.
    def ensure_package_metadata(release, entry)
      effective = effective_entry(release, entry)
      shard_name = shard_name_for(effective)
      content = "#{JSON.pretty_generate(effective)}\n"
      staged_shards[shard_name] = { content: content, entry: effective }
      ensure_metadata_asset(release, shard_name, content)
      metadata_assets(effective).each do |name, sha|
        ensure_metadata_asset(release, "#{name}#{SIDECAR_SUFFIX}", "#{sha}  #{name}\n")
      end
    end

    # The shard documents as served (the OCI `org.tebako.runtime.shard`
    # annotation is the shard JSON VERBATIM — spec 38 §3/§5.4).
    def staged_shards
      @staged_shards ||= {}
    end

    # The bundle pairs this leg's OCI sink pushes (spec 38 §7): the
    # bundle Pathname beside the effective manifest entry the shard
    # speaks with.
    def record_oci_bundles(bundles, entries)
      @oci_bundles = entries.filter_map do |entry|
        bundle = entry[:bundle]
        next unless bundle

        { entry: entry, path: bundles[package_stem(bundle[:filename])] }
      end
    end

    def oci_publisher
      @oci_publisher ||= Oci::Publisher.new(config: @config, env: ENV)
    end

    # Per-file-era lines stay on their git-host releases forever and
    # never publish to OCI (spec 38 §5); a configured OCI destination on
    # such a line fails closed by name before any upload.
    def validate_oci_policy!
      return unless oci_publisher.enabled?
      return if bundle_publish?

      raise Error, "OCI runtime publishing requires the bundle-era publish shape (spec 36 §2): this factory " \
                   "declared bundle_publish? false — per-file-era lines stay on their git-host releases and never " \
                   "publish to OCI (spec 38 §5)"
    end

    # The leg's second sink (spec 38 §7): after the GitHub upload and
    # completeness gate succeed, push each runtime bundle artifact with
    # its shard annotation under the bundle STEM tag. Dormant unless
    # OCI_REPO is configured.
    def publish_oci(release)
      return unless oci_publisher.enabled?

      (@oci_bundles || []).each { |bundle| push_oci_bundle(release, bundle) }
    end

    def push_oci_bundle(release, bundle) # rubocop:disable Metrics/AbcSize, Metrics/MethodLength
      entry = bundle[:entry]
      bundle_filename = entry.dig(:bundle, :filename)
      unless bundle_filename
        raise Error, "the OCI runtime-bundle push needs the shard's bundle block — re-run with the bundle-era " \
                     "publish shape (spec 36 §3)"
      end

      stem = package_stem(bundle_filename)
      shard = staged_shards["#{stem}#{SHARD_SUFFIX}"]
      if shard.nil? || shard[:content].nil?
        raise Error, "the shard #{stem}#{SHARD_SUFFIX} was never staged — the OCI shard annotation has no source"
      end

      effective = shard[:entry]
      bundle_filename = effective.dig(:bundle, :filename)
      bytes = oci_bundle_bytes(release, bundle_filename, effective.dig(:bundle, :sha256), bundle[:path])
      outcome = oci_publisher.push_runtime_bundle(
        stem: stem,
        bundle_filename: bundle_filename,
        bundle_bytes: bytes,
        shard_json: shard[:content]
      )
      note_oci_outcome(oci_publisher.repo, outcome)
    end

    # The bytes the release serves for this bundle (byte-truthful for a
    # settled package: the local build may differ from the previous
    # entry's pin, so the release asset is the source); the shard's
    # bundle pin must agree.
    def oci_bundle_bytes(release, bundle_filename, expected_sha, local_path) # rubocop:disable Metrics/MethodLength
      if local_path && Pathname.new(local_path).file? &&
         Digest::SHA256.file(local_path).hexdigest == expected_sha
        return File.binread(local_path)
      end

      asset = find_asset(release, bundle_filename)
      unless asset
        raise Error, "the OCI runtime bundle #{bundle_filename} is not on the release — nothing truthful to push"
      end

      bytes = with_transient_retries("download #{bundle_filename}") do
        @client.get(asset.browser_download_url)
      end.to_s
      actual = Digest::SHA256.hexdigest(bytes)
      return bytes if actual == expected_sha

      raise Error, "the release asset #{bundle_filename} hashes to #{actual}, the shard pins #{expected_sha} — " \
                   "refusing to push a disagreement to OCI"
    end

    def note_oci_outcome(repo, outcome)
      if outcome.skipped
        puts "#{repo}:#{outcome.tag} already names these bytes — the idempotent re-publish skip"
      else
        puts "Pushed OCI runtime bundle #{outcome.origin} (tag #{outcome.tag})"
      end
    end

    # The asset name -> sha256 pairs a package's metadata covers. Per-file
    # era: the exe, its .tfs image and its .dll facet. Bundle era (spec 36
    # §3): the bundle is the ONE served payload asset — the entry's
    # exe/image/dll fields are member pins, not served names, so they earn
    # no sidecar — UNLESS the entry carries the co-publish witness, when
    # the members ARE served standalone beside the bundle and earn theirs.
    # Both eras: the derived blksum sidecar (spec 39 §3) IS a served
    # standalone asset, so it earns its own .sha256 sidecar like
    # every served name. The declared SBOM documents (runtime-manifest
    # MINOR 3) are likewise served standalone in both eras and earn
    # theirs.
    def metadata_assets(entry)
      served = bundle_metadata(entry)
      served.merge!(per_file_metadata(entry)) unless entry[:bundle] && !entry[:per_file_assets]
      served.merge(blksum_metadata(entry)).merge(sbom_metadata(entry))
    end

    def bundle_metadata(entry)
      entry[:bundle] ? { entry[:bundle][:filename] => entry[:bundle][:sha256] } : {}
    end

    def per_file_metadata(entry)
      { entry[:filename] => entry[:sha256] }
        .merge(facet_metadata(entry, :image))
        .merge(facet_metadata(entry, :dll))
    end

    def facet_metadata(entry, facet)
      block = entry[facet]
      block ? { block[:filename] => block[:sha256] } : {}
    end

    # The blksum sidecar's name -> sha256 pair when the entry declares it
    # (spec 39 §3's `image.blksum` pin); a pre-blksum previous entry
    # declares nothing and earns nothing (byte-truthful metadata).
    def blksum_metadata(entry)
      block = entry.dig(:image, :blksum)
      block ? { block[:filename] => block[:sha256] } : {}
    end

    # The declared SBOM documents' name -> sha256 pairs (the additive
    # sbom block, runtime-manifest MINOR 3); a pre-SBOM entry declares
    # nothing and earns nothing (byte-truthful metadata).
    def sbom_metadata(entry)
      (entry[:sbom] || {}).values.to_h { |block| [block[:filename], block[:sha256]] }
    end

    def shard_name_for(entry)
      "#{package_stem(entry[:filename])}#{SHARD_SUFFIX}"
    end

    # A settled package (any of its assets kept their previous bytes) speaks
    # with the previous entry's voice; a never-published settle has nothing
    # truthful to keep and never reaches here (upload_package re-raised).
    # The co-publish adoption exception (spec 36 §3): the previous bundle-era
    # entry predates the witness, and this run repaired the standalone
    # members out of the settled bundle — the entry keeps the previous pins
    # (they pin exactly those bytes) and gains the witness, the served
    # blksum pin, and the members' signature declarations, each only when
    # the asset it names verifiably landed.
    def effective_entry(release, entry)
      names = [entry[:filename], entry.dig(:image, :filename), entry.dig(:dll, :filename),
               entry.dig(:image, :blksum, :filename)].compact
      return entry unless names.any? { |name| settled?(name) }

      previous = previous_entry_for(entry[:filename]) || entry
      return previous unless entry[:per_file_assets] && !previous[:per_file_assets]
      return previous unless copublish_members_landed?(release, previous)

      witnessed_repair_entry(release, previous, entry)
    end

    # The witness gate: the standalone members the previous entry pins are
    # all on the release (landed this run through the repair, or served all
    # along). A witness without its assets is the invalid publish.
    def copublish_members_landed?(release, entry)
      names = [entry[:filename], entry.dig(:image, :filename), entry.dig(:dll, :filename)].compact
      names.all? { |name| find_asset(release, name) }
    end

    # The adoption shard: the previous entry verbatim (its pins describe
    # the served bytes exactly) plus the co-publish witness, the blksum pin
    # read off the landed sidecar's listing digest (byte-truthful by
    # construction — never the fresh build's derivation), and the members'
    # signature declarations on signing-enabled lines (spec 09 §5's
    # every-served-name rule; the in-leg sign pass fulfills them).
    def witnessed_repair_entry(release, previous, fresh)
      repaired = Marshal.load(Marshal.dump(previous))
      repaired[:per_file_assets] = true
      blksum_name = fresh.dig(:image, :blksum, :filename)
      blksum_sha = blksum_name && listed_digest(release, blksum_name)
      repaired[:image][:blksum] = { filename: blksum_name, sha256: blksum_sha } if blksum_sha && repaired[:image]
      declare_repaired_member_signatures(repaired)
      repaired
    end

    def declare_repaired_member_signatures(entry)
      return unless signing_enabled?

      keyid = signing_keyid
      pqc_keyid = pqc_signature_keyid
      declare_artifact_signature(entry, keyid, pqc_keyid)
      %i[image dll].each do |facet|
        block = entry[facet]
        declare_artifact_signature(block, keyid, pqc_keyid) if block
      end
    end

    # One metadata asset, converged: already-current bytes (the listing's
    # digest matches) never re-upload; drift replaces through the
    # convergence loop. Metadata uploads are tiny — the scratch file only
    # exists to give force_upload a basename.
    def ensure_metadata_asset(release, name, content)
      if listed_digest(release, name) == Digest::SHA256.hexdigest(content)
        puts "#{name} is already current on the release — skipping"
        return
      end

      Dir.mktmpdir do |dir|
        file = Pathname.new(dir).join(name).tap { |path| path.write(content) }
        force_upload(release, file)
      end
    end

    def audit_only?
      ENV["AUDIT_ONLY"] == "true"
    end

    def backfill_only?
      ENV["BACKFILL_METADATA"] == "true"
    end

    def shard_assets(release)
      all_assets(release).select { |asset| asset.name.end_with?(SHARD_SUFFIX) }
    end

    def download_shard_entry(asset)
      body = with_transient_retries("shard #{asset.name}") { @client.get(asset.browser_download_url) }.to_s
      deep_symbolize(JSON.parse(body))
    end

    # The package stems a set of entries covers (exe + .tfs/.dll facets).
    def covered_stems(entries)
      entries.flat_map { |entry| metadata_assets(entry).keys }
             .map { |name| package_stem(name) }.uniq
    end

    # BACKFILL_METADATA=true — the one-shot migration / repair pass for a
    # release published before per-asset metadata: every listed payload
    # asset gets its sidecar (the listing's server-computed digest is the
    # served bytes' truth; the monolith's recorded sha is the digest-less
    # fallback, and a disagreement is named loudly) and every package its
    # shard (synthesized from the monolithic manifest.json — the only other
    # place the non-derivable fields live). It never touches a monolith or
    # the notes (spec 13 §2a: nothing derives them server-side anymore).
    def backfill_release
      release = find_release
      raise "BACKFILL: no release found for tag #{@tag}" unless release

      entries = previous_monolith_entries
      raise "BACKFILL needs the release's monolithic manifest.json as the shard source — none found" if entries.empty?

      backfill_sidecars(release, entries)
      backfill_shards(release, entries)
    end

    def backfill_sidecars(release, entries)
      all_assets(release).map(&:name)
                         .select { |name| name.start_with?("tebako-runtime-") }
                         .reject { |name| name.end_with?(SIDECAR_SUFFIX, SHARD_SUFFIX) }
                         .each { |name| backfill_sidecar(release, entries, name) }
    end

    def backfill_sidecar(release, entries, name)
      return if find_asset(release, "#{name}#{SIDECAR_SUFFIX}")

      entry = previous_entry_covering_in(entries, name)
      raise "BACKFILL: no manifest.json entry covers #{name}" unless entry

      sha = backfilled_sha(release, entry, name)
      ensure_metadata_asset(release, "#{name}#{SIDECAR_SUFFIX}", "#{sha}  #{name}\n")
    end

    # The sha a backfilled sidecar carries: the listing's server-computed
    # digest (the served bytes' truth) wins; the monolith's record is the
    # digest-less fallback; a disagreement between them is named loudly.
    def backfilled_sha(release, entry, name)
      recorded = previous_sha_for(entry, name)
      digest = listed_digest(release, name)
      if digest && recorded && digest != recorded
        puts "::warning::#{name}: the served bytes (#{digest[0, 12]}…) disagree with the manifest.json " \
             "record (#{recorded[0, 12]}…) — the sidecar follows the served bytes"
      end
      sha = digest || recorded
      raise "BACKFILL: no sha256 available for #{name} (no listing digest, no manifest.json record)" unless sha

      sha
    end

    def backfill_shards(release, entries)
      entries.each do |entry|
        next if find_asset(release, shard_name_for(entry))

        shard = "#{JSON.pretty_generate(digest_truthed_entry(release, entry))}\n"
        ensure_metadata_asset(release, shard_name_for(entry), shard)
      end
    end

    # The monolith entry with every sha field re-anchored to the listing's
    # server-computed digest (the served bytes' truth) when the two
    # disagree — the incident's hand repair proved the record can lie; the
    # digest never does. backfill_sidecars has already named every
    # disagreement loudly by the time this runs.
    def digest_truthed_entry(release, entry)
      truthed = entry.dup
      truthed[:sha256] = listed_digest(release, entry[:filename]) || entry[:sha256]
      %i[image dll].each do |facet|
        block = entry[facet]
        next unless block

        truthed[facet] = block.merge(sha256: listed_digest(release, block[:filename]) || block[:sha256])
      end
      truthed
    end

    # previous_entry_covering over a given entry list (the backfill's
    # monolith read), same facet-aware lookup.
    def previous_entry_covering_in(entries, filename)
      entries.find do |entry|
        metadata_assets(entry).keys.include?(filename)
      end
    end

    def report_missing_packages(packages)
      executables, images, dlls = package_names(packages)
      report_missing_executables(executables)
      report_image_gaps(executables, images)
      report_dll_gaps(executables, dlls)
    end

    def package_names(packages)
      executables, images, dlls = partition_packages(packages)
      [
        executables.map { |package| package.basename.to_s.sub(/\.exe\z/, "") },
        images.map { |package| package.basename.to_s.sub(/\.tfs\z/, "") },
        dlls.map { |package| package.basename.to_s.sub(/\.dll\z/, "") }
      ]
    end

    def report_missing_executables(found)
      missing = expected_package_names - found
      return if missing.empty?

      puts "::warning::Release incomplete: #{missing.size} expected runtime package(s) are missing"
      missing.sort.each { |name| puts "::warning::Missing runtime package: #{name}" }
      puts "Continuing with #{found.size} available package(s); the completeness check at " \
           "the end of the publish fails the run if these are still missing"
    end

    # The per-leg gate (also the audit's): a failed build leg simply never
    # lands its package — the release must not LOOK complete when it is
    # not. After the uploads, re-list the release assets (paginated) and
    # compare against this leg's expected set: every matrix package
    # (windows names may carry .exe), its filesystem image, its windows
    # runtime DLL, each landed file's .sha256 sidecar and the package's
    # .manifest.json shard.
    # Any gap fails the run loudly; without an expected matrix there is
    # nothing to verify against (warn and pass). With require_signatures
    # (the coordinator's audit on a signing-enabled line), every landed
    # name additionally owes its own `.asc` (spec 09 §5's no-fold rule) —
    # the publish-time gate passes false: the leg signs AFTER its upload.
    def verify_completeness(release, require_signatures: false)
      packages = expected_package_names
      if packages.empty?
        puts "::warning::No expected matrix available; release completeness is not verifiable"
        return
      end

      missing = missing_assets(release, packages, require_signatures: require_signatures)
      return if missing.empty?

      puts "::error::Release #{@tag} is incomplete: #{missing.size} expected asset(s) missing"
      missing.sort.each { |name| puts "::error::Missing asset: #{name}" }
      raise "Release #{@tag} is incomplete (#{missing.size} missing asset(s))"
    end

    def missing_assets(release, packages, require_signatures: false)
      present = all_assets(release).map(&:name)
      packages.flat_map do |name|
        missing_package_assets(release, present, name, require_signatures: require_signatures)
      end
    end

    # One expected package's gaps. Windows executables may or may not carry
    # the .exe suffix (the artifact naming is still settling), so the exe
    # expectation matches both. Metadata expectations ride on what actually
    # landed — a package whose exe never landed reports its own name only,
    # never a cascade of secondary sidecar/shard gaps (one error per gap).
    # The blksum sidecar (spec 39 §3) is expected ONLY when the package's
    # shard declares the `image.blksum` pin — a pre-blksum release's audit
    # stays green (the additive-key compat rule), and a missing shard
    # reports its own gap only. The shard-declared SBOM documents
    # (runtime-manifest MINOR 3) follow the same rule.
    def missing_package_assets(release, present, name, require_signatures: false)
      return missing_bundle_assets(release, present, name, require_signatures: require_signatures) if bundle_publish?

      exe = [name, "#{name}.exe"].find { |candidate| present.include?(candidate) }
      landed, missing = expected_facets(name).partition { |facet| present.include?(facet) }
      shard = served_shard(release, present, name)
      landed, missing = split_additive_expectations(shard, present, landed, missing)
      missing.unshift(name) unless exe
      return missing if exe.nil?

      missing + missing_metadata(present, name, [exe] + landed, require_signatures: require_signatures)
    end

    # Spec 36's completeness shape: the bundle is the leg's ONE payload
    # asset; a landed bundle owes its sidecar and the package's shard
    # (plus an .asc of each on signing-enabled audits). The declared
    # blksum sidecar (spec 39 §3) is a standalone served asset in this
    # era too — expected, with its own metadata, when the shard pins it —
    # and the shard-declared SBOM documents (runtime-manifest MINOR 3)
    # likewise; a shard carrying the co-publish witness (spec 36 §3's
    # per_file_assets) owes the standalone per-file assets beside the
    # bundle.
    def missing_bundle_assets(release, present, name, require_signatures: false)
      bundle = "#{name}#{Bundler::BUNDLE_SUFFIX}"
      return [bundle] unless present.include?(bundle)

      shard = served_shard(release, present, name)
      landed, missing = split_additive_expectations(shard, present, [bundle], [])
      landed, missing = split_copublish_expectation(shard, present, name, landed, missing)
      missing + missing_metadata(present, name, landed, require_signatures: require_signatures)
    end

    # The shard-declared additive asset expectations (the blksum sidecar
    # pin, the SBOM documents): each declared name joins the landed set
    # when present, the missing set when not.
    def split_additive_expectations(shard, present, landed, missing)
      landed, missing = split_blksum_expectation(shard, present, landed, missing)
      split_sbom_expectation(shard, present, landed, missing)
    end

    # The shard-declared blksum expectation (spec 39 §3): the shard is the
    # declaration's only authority (the additive `image.blksum` key), so
    # the audit reads it. A shard that declares no pin expects nothing (a
    # pre-blksum release audits green); a shard that never landed already
    # reports its own gap, so it adds no secondary blksum gaps; an
    # unreadable shard warns and expects nothing (never a silent failure —
    # the shard's own gap is the gate's business). A DECLARED sidecar that
    # never landed reports its own name only — its sidecar/.asc cascade
    # rides the landed set, one error per gap.
    def split_blksum_expectation(shard, present, landed, missing)
      declared = shard&.dig("image", "blksum", "filename")
      return [landed, missing] unless declared

      if present.include?(declared)
        [landed + [declared], missing]
      else
        [landed, missing + [declared]]
      end
    end

    # The shard-declared SBOM expectation (runtime-manifest MINOR 3):
    # like the blksum pin, the shard is the declaration's only authority
    # (the additive `sbom` block) — a pre-SBOM shard expects nothing (the
    # additive-key compat rule), and a missing shard reports its own gap
    # only. A DECLARED document that never landed reports its own name;
    # its sidecar/.asc cascade rides the landed set (one error per gap).
    def split_sbom_expectation(shard, present, landed, missing)
      declared = shard_sbom_filenames(shard)
      return [landed, missing] if declared.empty?

      landed_now, gaps = declared.partition { |name| present.include?(name) }
      [landed + landed_now, missing + gaps]
    end

    # The SBOM document names a served shard declares (string-keyed JSON
    # — the audit's shard read); [] for a pre-SBOM or missing shard.
    def shard_sbom_filenames(shard)
      sbom = shard&.dig("sbom")
      return [] unless sbom.is_a?(Hash)

      [sbom.dig("exe", "filename"), sbom.dig("image", "filename")].compact
    end

    # The shard-witnessed co-publish expectation (spec 36 §3): a shard
    # carrying per_file_assets: true owes the standalone per-file assets —
    # the exe (either spelling), the image, the windows DLL — beside the
    # bundle; each landed member earns its metadata through the landed
    # set. An unwitnessed shard expects nothing (bundle-only lines audit
    # green), and a missing exe reports its own gap only, never a
    # cascade (the one-error-per-gap rule).
    def split_copublish_expectation(shard, present, name, landed, missing)
      return [landed, missing] unless shard && shard["per_file_assets"] == true

      exe = [name, "#{name}.exe"].find { |candidate| present.include?(candidate) }
      facets_landed, facets_missing = expected_facets(name).partition { |facet| present.include?(facet) }
      gaps = facets_missing
      gaps = [name] + gaps unless exe
      [landed + [exe, *facets_landed].compact, missing + gaps]
    end

    # The package's served shard as parsed JSON — the declarations' only
    # authority (the additive keys gate the audit's expectations). nil
    # when the shard never landed (its own gap is the gate's business) or
    # cannot be read (loudly — the audit never guesses an expectation).
    def served_shard(release, present, name)
      shard = "#{name}#{SHARD_SUFFIX}"
      return nil unless present.include?(shard)

      download_asset_json(find_asset(release, shard))
    rescue StandardError => e
      puts "::warning::could not read #{shard} for the additive expectations (#{e.class}: #{e.message}) — " \
           "no additive assets are expected of this package"
      nil
    end

    # The non-executable artifacts a package is expected to carry: the
    # filesystem image everywhere, and the runtime DLL on windows WHEN the
    # factory ships that facet (the ruby/python shape: the exe's imports
    # resolve against the PE sibling the store materializes). An
    # exec-cache runtime — the openjdk shape, julia among them — carries
    # the whole SDK tree (libjulia & co.) in the env image, which the
    # driver materializes host-side; it declares no DLL install name and
    # the gate must never demand the facet it never publishes.
    def expected_facets(name)
      facets = ["#{name}.tfs"]
      facets << "#{name}.dll" if name.include?("windows") && dll_facet?(name)
      facets
    end

    # Whether the package owes a windows runtime-DLL facet, per the
    # adapter's dll_install_name declaration (nil → the runtime ships no
    # DLL facet). An unparseable name keeps the expectation — the closed
    # gate: a drifted name grammar must never silently shrink a release's
    # expected asset set.
    def dll_facet?(name)
      version, host_id = parse_package_filename(name)
      return true if version.nil?

      !@config.adapter.dll_install_name(version, host_id).nil?
    end

    # The metadata a landed package owes: one sidecar per landed asset plus
    # its shard — and, when signatures are required (spec 09 §5: no
    # artifact is ever "covered by" another's signature), one `.asc` per
    # landed asset, per sidecar, and per shard.
    def missing_metadata(present, name, landed, require_signatures: false)
      expected = landed.map { |asset| "#{asset}#{SIDECAR_SUFFIX}" } + ["#{name}#{SHARD_SUFFIX}"]
      expected += (landed + expected).map { |asset| "#{asset}.asc" } if require_signatures
      expected.reject { |asset| present.include?(asset) }
    end

    # The windows legs of a DLL-facet factory (ruby/python) ship the
    # runtime DLL as a third artifact: a windows executable without its
    # DLL cannot load any native extension, and an unowned DLL means a
    # leg's upload never landed. Exec-cache runtimes (the openjdk shape)
    # declare no facet and are never warned about (dll_facet?).
    def report_dll_gaps(executables, dlls)
      windows = executables.select { |name| name.include?("windows") && dll_facet?(name) }
      (windows - dlls).sort.each do |name|
        puts "::warning::Runtime package #{name} has no runtime DLL (#{name}.dll); " \
             "the windows runtime cannot load native extensions without it"
      end
      (dlls - executables).sort.each do |name|
        puts "::warning::Runtime DLL #{name}.dll has no matching runtime package; " \
             "it is uploaded but carries no manifest entry"
      end
    end

    def report_image_gaps(executables, images)
      (executables - images).sort.each do |name|
        puts "::warning::Runtime package #{name} has no filesystem image (#{name}.tfs); " \
             "the package stays consumable but the image-era lean flow cannot use it"
      end
      (images - executables).sort.each do |name|
        puts "::warning::Filesystem image #{name}.tfs has no matching runtime package; " \
             "it is uploaded but carries no manifest entry"
      end
    end

    def remove_existing_asset(release, filename)
      puts "Deleting existing asset #{filename}"
      existing = find_asset(release, filename)
      return unless existing

      with_transient_retries("delete #{filename}") { @client.delete_release_asset(existing.id) }
      drop_asset_from_memo(existing.id) # the deleted asset leaves the listing
      wait_for_absence_best_effort(release, filename, existing)
    end

    # GitHub asset deletion is only eventually consistent: a same-name
    # re-upload 422s until the delete propagates. Poll for the absence,
    # SLEEPING between polls, under an overall wall-clock deadline; when
    # propagation outlasts the deadline the named error fires — the wait
    # never spins and never silently gives up (the 2026-08-20 publish
    # burned its whole job timeout on a wait whose outcome nobody could
    # act on). The poll interval, deadline, and grace constants live in
    # Convergence — the signer shares the discipline.
    def wait_for_absence(release, filename, asset, deadline: DELETION_PROPAGATION_DEADLINE) # rubocop:disable Metrics/MethodLength
      started = monotonic_now
      loop do
        if asset_deleted?(release, asset)
          name_release_grace(filename)
          return
        end

        if monotonic_now - started >= deadline
          raise DeletionPropagationTimeout,
                "the deletion of #{filename} has not propagated within #{deadline}s — " \
                "the asset name stays 422-blocked server-side"
        end

        puts "Waiting for the deletion of #{filename} to propagate..."
        sleep DELETION_PROPAGATION_POLL_INTERVAL
      end
    end

    # The settle between "the deletion shows in the listing" and "the upload
    # validator lets the name go" (0.16.8: ~15 s past the script's own wait).
    def name_release_grace(filename)
      puts "#{filename} left the listing; giving the name #{DELETION_PROPAGATION_GRACE}s to free up server-side"
      sleep DELETION_PROPAGATION_GRACE
    end

    # The propagation poll is a bounded single-asset existence read by id:
    # one API call per poll. Re-listing ~4 asset pages per poll (the
    # previous shape) is what, at catalog size, drained the token's hourly
    # request window mid-publish. The real API always hands listed assets an
    # api url; the fallback rebuilds it from the release url.
    def asset_deleted?(release, asset)
      with_transient_retries("asset #{asset.id} existence") do
        @client.release_asset(asset.url || "#{release.url}/assets/#{asset.id}")
      end
      false
    rescue Octokit::NotFound
      true
    end

    # The bounded wait after a delete, best-effort at the call sites that
    # have a retry budget behind them: over-deadline propagation is a loud
    # warning, and the upload's 422-by-content handler + per-asset budget
    # absorb the still-held name.
    def wait_for_absence_best_effort(release, filename, asset)
      wait_for_absence(release, filename, asset)
    rescue DeletionPropagationTimeout => e
      puts "::warning::#{e.message}"
    end

    # release.assets is an embedded array capped at 30 entries, and a raw
    # rels[:assets].get is NOT auto-paginated either (auto_paginate covers
    # client methods, not Sawyer rel gets) — with 100+ assets most lookups
    # silently miss. Walk the pages explicitly, MEMOIZED per process: a full
    # publish fetches the listing once instead of ~3 pages per file (~1000
    # calls at catalog size — the reads that drained the tebako-ci token's
    # hourly window on the 0.16.6 publish). Our own mutations update the
    # memo IN PLACE (an upload appends the response's asset record, a delete
    # drops by id) — never a re-listing; another actor's mutations are
    # invisible by design — the global publish serialization means none
    # exist within a run.
    def all_assets(release)
      @all_assets ||= begin
        page = with_transient_retries("asset listing") { release.rels[:assets].get }
        assets = page.data
        while (nxt = page.rels[:next])
          page = with_transient_retries("asset listing page") { nxt.get }
          assets += page.data
        end
        capture_initial_assets(assets)
        assets
      end
    end

    # A 422 for a name the memo does not list can mean this run's own
    # interrupted POST landed server-side after the start snapshot. Re-list
    # once to see it — the start snapshot is never overwritten, so the
    # arrived asset is correctly classified as this run's own conflict.
    def refresh_assets(release)
      @all_assets = nil
      all_assets(release)
    end

    # In-place memo updates for our own mutations. A nil memo stays nil:
    # the next read fetches the listing fresh.
    def record_asset_upload(asset)
      @all_assets&.push(asset)
    end

    def drop_asset_from_memo(asset_id)
      @all_assets&.delete_if { |asset| asset.id == asset_id }
    end

    def find_asset(release, filename)
      all_assets(release).find { |a| a.name == filename }
    end

    def run
      process_release
    rescue StandardError => e
      puts "Error: #{e.message}"
      puts e.backtrace
      exit 1
    end

    def upload_package(release, package) # rubocop:disable Metrics/MethodLength, Metrics/AbcSize
      filename = package.basename.to_s
      puts "Processing #{filename}..."
      if settled?(filename)
        # A settled stem stands its facets down ONLY when they are on the
        # release — a facet that never landed has nothing to keep, and on a
        # co-publish line the byte-truthful source is the settled bundle
        # itself (its members ARE the previous entry's pins).
        return repair_settled_absent_asset(release, filename) if copublish? && !find_asset(release, filename)

        puts "#{filename} kept its previous bytes earlier in this publish run — " \
             "the settled asset is never re-attempted; the refresh lands on a republish onto a recreated release object"
        return nil
      end
      return filename if skip_existing_asset?(release, filename, package: package)

      perform_upload(release, package, filename)
      filename
    rescue Octokit::UnprocessableEntity
      # The wedged-name class: a delete+recreate tonight 422s for hours —
      # the replace cannot land within the budget. Only the recovery
      # replaces reach this rescue now (byte-differing assets warn-keep in
      # skip_existing_asset? before any delete — byte-immutable per name,
      # absolutely: a forced republication recreates the release OBJECT
      # coordinator-side, never an asset here). Keep
      # the release's existing asset AND its previous manifest entry
      # (byte-truthful, never a mismatch) and complete the publish; the
      # refreshed bytes land on a later republish onto a recreated release
      # object. A
      # never-published asset has nothing to keep — that re-raises by name.
      # Facets count: the manifest keys a .tfs/.dll under its package's
      # entry, so the facet's previous bytes live in the package entry's
      # facet block (the 2026-08-20 publish died here — a wedged .tfs
      # re-raised, killing the platform's invocation and re-attempting the
      # same pair on the next).
      raise if previous_entry_covering(filename).nil?

      puts "::warning::#{filename} could not replace the wedged asset — " \
           "keeping the previous asset + manifest entry (byte-truthful); " \
           "the refresh lands on a recreated-object republish"
      settle_asset!(filename)
      nil
    end

    # The settled-stem co-publish repair (spec 36 §3 adoption on a
    # bundle-era release): the stem settled (the byte-immutable keep — the
    # build is not bit-reproducible), so the package speaks with the
    # previous entry's voice — but the previous bundle-era publish never
    # served the standalone members. The settled bundle on the release
    # holds exactly the bytes the previous entry pins (that is what the
    # bundle IS), so the members are served from it: extract, verify
    # against the pin, upload. A member absent with nothing truthful to
    # repair from (no previous entry, no pin, no bundle asset) is a named
    # error — never a silent skip, never a lying upload.
    def repair_settled_absent_asset(release, filename)
      if Blksum.blksum_file?(Pathname.new(filename))
        repair_settled_blksum(release, filename)
      else
        repair_settled_member(release, filename)
      end
    end

    def repair_settled_member(release, filename)
      entry = previous_entry_for_stem(filename)
      bundle_asset = repair_bundle_asset(release, entry, filename)
      member = verified_bundle_member(release, bundle_asset, entry, filename)
      puts "Repairing #{filename} from the settled bundle #{bundle_asset.name} " \
           "(the co-publish adoption serves the bundle's own members standalone — byte-identical with the pin)"
      perform_upload(release, member, filename)
      filename
    end

    # The settled bundle asset the previous entry pins this member over, or
    # a named error: an absent member with nothing truthful to repair from
    # (no previous entry, no pin, no bundle asset) is never silently
    # skipped and never freshly uploaded over a settled voice.
    def repair_bundle_asset(release, entry, filename)
      pin = entry && member_pin_for(entry, filename)
      bundle_asset = entry && find_asset(release, entry&.dig(:bundle, :filename))
      return bundle_asset if pin && bundle_asset

      raise Error, "#{filename} never landed on the release and its settled package has nothing truthful " \
                   "to repair from (no previous entry pinning it over a served bundle) — " \
                   "the refresh lands on a republish onto a recreated release object"
    end

    # The member's extraction, verified against the previous entry's pin —
    # the bundle's contents and the shard must agree, or neither is served.
    def verified_bundle_member(release, bundle_asset, entry, filename)
      member = extracted_bundle_members(release, bundle_asset)[filename]
      actual = member && Digest::SHA256.file(member).hexdigest
      return member if member && actual == member_pin_for(entry, filename)

      raise Error, "#{filename} extracted from the settled bundle #{bundle_asset.name} does not hash to the " \
                   "package's published pin (#{actual || "not a member"}) — the bundle and the shard " \
                   "disagree; refusing to serve either reading (byte-truthful, never a guess)"
    end

    # The derived blksum sidecar of a settled package derives from the
    # SERVED image bytes — never the fresh build's (they did not land).
    # The served bytes are the just-repaired extraction when this run
    # landed the image, else the release's own image asset.
    def repair_settled_blksum(release, filename)
      image_name = filename.delete_suffix(Blksum::SIDECAR_SUFFIX)
      image = served_image_path(release, image_name)
      blksum = Blksum.for_image(image)
      sidecar = Pathname.new(Dir.mktmpdir).join(filename).tap { |path| path.write(blksum.render) }
      puts "Repairing #{filename} derived from the served image #{image_name} (spec 39 §3)"
      perform_upload(release, sidecar, filename)
      filename
    end

    def served_image_path(release, image_name)
      extracted = repaired_image_extraction(release, image_name)
      return extracted if extracted

      asset = find_asset(release, image_name)
      unless asset
        raise Error, "the served image #{image_name} is not on the release — cannot derive its blksum sidecar"
      end

      bytes = with_transient_retries("download #{image_name}") { @client.get(asset.browser_download_url) }.to_s
      Pathname.new(Dir.mktmpdir).join(image_name).tap { |path| path.binwrite(bytes) }
    end

    # The image's extraction when this run repaired it (the just-landed
    # bytes), nil when the image was never extracted here.
    def repaired_image_extraction(release, image_name)
      entry = previous_entry_for_stem(image_name)
      bundle_asset = entry && find_asset(release, entry&.dig(:bundle, :filename))
      bundle_asset && extracted_bundle_members(release, bundle_asset)[image_name]
    end

    # The previous manifest entry of the package stem an asset name belongs
    # to (the exe, its facets, the derived sidecars, the bundle — one
    # stem). previous_entry_covering's metadata-assets walk does not serve
    # here: an UNWITNESSED bundle-era entry's metadata covers the bundle
    # alone, while the repair needs the member pins it still carries.
    def previous_entry_for_stem(filename)
      stem = package_stem(filename)
      previous_manifest_entries.find { |entry| package_stem(entry[:filename]) == stem }
    end

    # The previous entry's pin for one member name: the exe at the top
    # level, the image/dll in their facet blocks. nil when the entry does
    # not pin the name (nothing truthful to verify an extraction against).
    def member_pin_for(entry, filename)
      return entry[:sha256] if entry[:filename] == filename

      %i[image dll].each do |facet|
        block = entry[facet]
        return block[:sha256] if block && block[:filename] == filename
      end
      nil
    end

    # The settled bundle's members, extracted once per bundle into a
    # process-lifetime scratch dir (the exe/image/dll repairs of one stem
    # share the one download). The bundle grammar is flat bare basenames
    # (Bundler writes them so); anything else is refused, never extracted.
    def extracted_bundle_members(release, bundle_asset)
      @extracted_bundles ||= {}
      @extracted_bundles[bundle_asset.name] ||= extract_bundle(release, bundle_asset)
    end

    def extract_bundle(_release, bundle_asset)
      url = bundle_asset.browser_download_url
      bytes = with_transient_retries("bundle #{bundle_asset.name}") { @client.get(url) }.to_s
      dir = Pathname.new(Dir.mktmpdir("tebako-release-bundle-"))
      Zlib::GzipReader.wrap(StringIO.new(bytes)) { |gzip| extract_tar_members(bundle_asset, gzip, dir) }
    end

    def extract_tar_members(bundle_asset, gzip, dir)
      members = {}
      Gem::Package::TarReader.new(gzip) do |tar|
        tar.each do |tar_entry|
          next unless tar_entry.file?

          name = flat_member_name(bundle_asset, tar_entry.full_name)
          members[name] = dir.join(name).tap { |path| path.binwrite(tar_entry.read) }
        end
      end
      members
    end

    # The bundle grammar is flat bare basenames (Bundler writes them so);
    # anything else is refused, never extracted.
    def flat_member_name(bundle_asset, name)
      return name if name == File.basename(name)

      raise Error, "bundle #{bundle_asset.name} carries the non-flat member #{name} — " \
                   "the spec 36 §2 grammar is bare basenames only; refusing to extract"
    end

    # The settled ledger — the durable half of warn-and-keep-previous. The
    # publish step runs the uploader once per platform (sequential
    # processes, one workspace); an asset settled in one invocation (the
    # byte-immutable keep, or a wedged recovery replace) must NEVER be
    # re-attempted by a later one (the 2026-08-20 publish re-attempted the
    # same wedged exe once per platform invocation and burned the whole
    # 150-minute job timeout doing it). The ledger file in the workspace
    # carries the settled package stems across the per-platform processes;
    # each job's fresh workspace starts it empty.
    SETTLED_LEDGER_ENV = "TEBAKO_PUBLISH_SETTLED_PATH"
    SETTLED_LEDGER_DEFAULT = ".tebako-publish-settled"

    def settled_ledger_path
      Pathname.new(ENV.fetch(SETTLED_LEDGER_ENV, SETTLED_LEDGER_DEFAULT))
    end

    # The settled package stems: this process's settles plus every earlier
    # invocation's, loaded once from the workspace ledger.
    def settled_stems
      @settled_stems ||= begin
        path = settled_ledger_path
        path.file? ? path.read.lines.map(&:chomp).reject(&:empty?).uniq : []
      end
    end

    # The package stem an asset name belongs to: the exe (with or without
    # .exe), its .tfs image, its .dll facet, the derived blksum sidecar
    # (spec 39 §3) and its .tar.gz bundle (spec 36) share one stem —
    # settling is package-scoped so a wedged exe also stands down its
    # facets (a fresh facet over previous package bytes would be a
    # mixed-version package). Longest suffix first.
    def package_stem(filename)
      filename.sub(/\.tar\.gz\z/, "").sub(/\.tfs\.blksum\.json\z/, "").sub(/\.(exe|tfs|dll)\z/, "")
    end

    def settled?(filename)
      settled_stems.include?(package_stem(filename))
    end

    def settle_asset!(filename)
      stem = package_stem(filename)
      return if settled_stems.include?(stem)

      settled_stems << stem
      settled_ledger_path.open("a") { |file| file.puts(stem) }
    end

    # The end-of-step summary: every package that kept its previous bytes
    # this run, in one loud block. The step still exits green — the design
    # is byte-truthful keep-previous, refresh on a recreated-object republish.
    def print_settled_summary
      return if settled_stems.empty?

      puts "=" * 78
      puts "Publish summary: #{settled_stems.size} package(s) kept their previous bytes this run"
      puts "(byte-immutable per name — byte-truthful keep-previous; the refresh lands on a recreated-object republish):"
      settled_stems.sort.each { |stem| puts "  - #{stem} (executable and its .tfs/.dll facets)" }
      puts "=" * 78
    end

    # A kept asset (the byte-immutable keep, or a wedged recovery
    # replace) keeps the release's previous bytes, so its published metadata
    # speaks with the previous ENTRY's voice (the served bytes' sha, never
    # the fresh one that did not land) — for the exe and its .tfs/.dll
    # facets alike. The ledger (not just this process's settles) decides: a
    # later per-platform invocation builds fresh entries for the kept
    # platform and must revert them too, or the shard/sidecars would
    # describe bytes the release does not serve. The revert itself lives in
    # effective_entry; this lookup is its source.
    def previous_entry_for(filename)
      previous_manifest_entries.find { |entry| entry[:filename] == filename }
    end

    # The warn-keep gate's lookup: the previous manifest entry whose bytes
    # cover this asset — the entry itself, or the entry whose image/dll
    # facet block names it (the manifest keys facets under their package).
    def previous_entry_covering(filename)
      previous_entry_covering_in(previous_manifest_entries, filename)
    end

    # An asset with the same name AND the same bytes is kept — an
    # unchanged artifact never re-uploads. A same-named asset whose bytes
    # DIFFER is kept too, loudly — a published release's payload assets
    # are byte-immutable per name, absolutely (owner-locked): the build
    # is not bit-reproducible, and the delete+re-upload of a differing
    # same-name asset is exactly what wedged names server-side on the
    # 0.16.6 re-publish — and the 0.16.28 republish (tebako-runtime-ruby#189):
    # a FORCE_REBUILD delete→re-upload wedged 51 legs at once, and only
    # recreating the release OBJECT freed the names. Force republication
    # therefore happens coordinator-side (the publish workflow deletes and
    # re-creates the release object before any leg fans out), never
    # per-asset here. Presence in the listing alone still proves
    # nothing (the v0.16.3 publish kept a never-committed "starter" stub
    # as "unchanged"): uncommitted stubs force the replace first, and a
    # digest-mismatched payload the previous manifest does not cover is
    # refused by name (PayloadWriteOnceConflict — write-once, never a
    # delete-replace).
    def skip_existing_asset?(release, filename, package: nil)
      return false unless find_asset(release, filename)
      return false if uncommitted_asset?(release, filename)
      return true if keep_published_asset?(release, filename)
      return false if digest_mismatch_without_previous_entry?(release, filename, package: package)

      puts "Skipping upload of existing asset #{filename} (unchanged)"
      true
    end

    # A listed asset whose upload never committed (state "starter" — the
    # stub an interrupted publisher leaves behind) holds the name but
    # serves no bytes: delete it so the caller re-uploads.
    def uncommitted_asset?(release, filename)
      asset = find_asset(release, filename)
      return false unless asset.respond_to?(:state) && asset.state == "starter"

      puts "Re-uploading #{filename}: the listed asset never committed (state \"starter\") — it serves no bytes"
      remove_existing_asset(release, filename)
      true
    end

    # A name the previous manifest carries no entry for (a first publish,
    # an unreadable manifest, or a .tfs/.dll facet the manifest keys under
    # its package) is verified against the listing's server-computed
    # digest instead of trusted on presence; a digest-less listing keeps
    # (conservative, as before). A differing listed digest is a pre-existing
    # payload conflict — raised by name (PayloadWriteOnceConflict), never
    # delete-replaced. Runs behind the byte-immutable keep: a differing
    # asset WITH previous coverage never reaches this check.
    def digest_mismatch_without_previous_entry?(release, filename, package: nil)
      return false unless previous_entry_for(filename).nil?

      digest = listed_digest(release, filename)
      current = current_shas[filename] || (package && Digest::SHA256.file(package).hexdigest)
      return false unless digest && current && digest != current

      raise_payload_write_once_conflict!(filename, digest, current)
    end

    # Byte-immutability keep (owner-locked): the release already carries an
    # asset under this name and its published bytes differ from the local
    # package's — the listing's server-computed digest is the authority,
    # the previous manifest's recorded sha the digest-less fallback. Keep
    # the published asset: warn with both shas and settle the package stem
    # so effective_entry reverts the published metadata to the previous
    # entry (byte-truthful for the published bytes) and no later
    # per-platform invocation re-attempts the replace. A name the previous
    # manifest does not cover has nothing truthful to keep — the digest
    # conflict gate above refuses it by name; same bytes (or an unreadable
    # manifest) fail conservative, as before.
    def keep_published_asset?(release, filename)
      previous = previous_entry_covering(filename)
      return false if previous.nil?

      published = listed_digest(release, filename) || previous_sha_for(previous, filename)
      current = current_shas[filename]
      return false unless published && current && published != current

      puts "::warning::#{filename} exists on the release with different bytes " \
           "(published #{published[0, 12]}…, local #{current[0, 12]}…) — byte-immutable per name; keeping the " \
           "previous asset + manifest entry (byte-truthful); the refresh lands on a recreated-object republish"
      settle_asset!(filename)
      true
    end

    # The sha256 the previous manifest records for this asset: the entry's
    # own sha for the executable, the image/dll facet block's sha for a
    # facet (facets key under their package's entry), the image's blksum
    # pin for the derived sidecar (spec 39 §3), the bundle block's sha for
    # the bundle (spec 36 — the bundle-era served asset).
    def previous_sha_for(entry, filename)
      blocks = [entry.dig(:image, :blksum), entry[:image], entry[:dll], entry[:bundle]]
      block = blocks.find { |candidate| candidate && candidate[:filename] == filename }
      block ? block[:sha256] : entry[:sha256]
    end

    def validate_environment
      %w[GITHUB_TOKEN TEBAKO_VERSION].each do |var|
        raise "#{var} environment variable is required" unless ENV[var]
      end
      # Armed signing on a publish leg: the keyid must be present and sane
      # BEFORE any mutation — a shard's `signature` declaration names it
      # (spec 09 §5/§9), and a leg that cannot declare must fail before
      # uploading, never ship an under-declared shard. Audits/backfills
      # declare nothing, so they never gate on it.
      return unless signing_enabled? && !audit_only? && !backfill_only?

      signing_keyid
      pqc_signature_keyid
    end

    def validate_packages_directory
      packages_dir = Pathname.new("runtime-packages")
      raise "No runtime packages directory found" unless packages_dir.directory?

      packages = packages_dir.glob("*").reject { |p| support_file?(p) }
      raise "No packages found in runtime-packages directory" if packages.empty?

      puts "Found packages:\n#{packages.map(&:basename).join("\n")}"
      packages
    end

    # `.abi` sidecars (the runtime's platform string), `.contract.yaml`
    # sidecars (the era-2 release card provenance), `.sha256` markers
    # (the image's store-layout trust anchor, spec 22 §6 — the boot
    # smoke's image-key input), `.blksum.json` sidecars (the spec 39 §3
    # derivation staged beside its image at entry-build time — still in
    # the directory when a re-run validates) and `.cdx.json` SBOM
    # documents (runtime-manifest MINOR 3 — staged beside their payloads
    # by the build leg, still in the directory on a re-run) are manifest
    # inputs / build outputs read in place — never packages of their own.
    def support_file?(path)
      path.extname == ".abi" || path.extname == ".sha256" ||
        path.basename.to_s.end_with?(CONTRACT_SIDECAR_SUFFIX, SBOM_SUFFIX) ||
        Blksum.blksum_file?(path)
    end
  end
end
