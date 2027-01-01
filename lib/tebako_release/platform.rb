# frozen_string_literal: true

# Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
# All rights reserved.
# This file is a part of tamatebako

require "rbconfig"

module TebakoRelease
  # The release-side platform vocabulary: (os id, arch id) ↔ the release
  # platform id used in runtime package names. Owned by tpkg::Platform
  # (tamatebako/tebako, docs/spec/03 §3); NOT derivable by formula
  # ("windows-ucrt64" carries no arch segment). windows/arm64 follows the
  # product's RESERVED release-asset name ("windows-ucrt-arm64" — the
  # aarch64-windows-ucrt triplet, which tpkg parses but rejects in payload
  # manifests until the platform ships). This is the release tooling's
  # mirror of that table; drift fails loudly in the factories' CI parity
  # checks.
  class Platform
    HOST_IDS = {
      %w[windows x86_64] => "windows-ucrt64",
      %w[windows arm64] => "windows-ucrt-arm64",
      %w[macos arm64] => "macos-arm64",
      %w[macos x86_64] => "macos-x86_64",
      %w[linux-gnu x86_64] => "linux-gnu-x86_64",
      %w[linux-gnu arm64] => "linux-gnu-arm64",
      %w[linux-musl x86_64] => "linux-musl-x86_64",
      %w[linux-musl arm64] => "linux-musl-arm64",
      %w[wasi wasm32] => "wasi-wasm32"
    }.freeze

    # The spec 38 §3 `org.tebako.triplet` annotation vocabulary (tpkg's
    # Platform::as_triplet mirror, the parity-checked table above's twin).
    TRIPLETS = {
      "windows-ucrt64" => "x86_64-windows-ucrt",
      "windows-ucrt-arm64" => "aarch64-windows-ucrt",
      "macos-arm64" => "aarch64-macos",
      "macos-x86_64" => "x86_64-macos",
      "linux-gnu-x86_64" => "x86_64-linux-gnu",
      "linux-gnu-arm64" => "aarch64-linux-gnu",
      "linux-musl-x86_64" => "x86_64-linux-musl",
      "linux-musl-arm64" => "aarch64-linux-musl",
      "wasi-wasm32" => "wasm32-wasi"
    }.freeze

    # The lookup for callers with no detected host (the release pipeline's
    # expected-asset model); the instance path shares the named failure.
    def self.host_id_for(os_id, arch_id)
      HOST_IDS.fetch([os_id, arch_id]) { raise Error, "no release platform id for #{os_id}/#{arch_id}" }
    end

    # The host triplet for a release platform id (spec 38 §3 annotation);
    # an unknown id falls back to itself (never a guess at another axis).
    def self.triplet_for(host_id)
      return nil if host_id.nil?

      TRIPLETS.fetch(host_id.to_s, host_id.to_s)
    end

    def initialize(ostype = RUBY_PLATFORM, arch = RbConfig::CONFIG["host_cpu"])
      @ostype = ostype
      @arch = arch
    end

    attr_reader :ostype

    # Platform id as used by runtime package names (e.g. "macos-arm64",
    # "windows-ucrt64").
    def host_id
      self.class.host_id_for(host_os_id, host_arch_id)
    end

    def exe_suffix
      @ostype =~ /msys|mingw|cygwin/ ? ".exe" : ""
    end

    private

    def host_os_id
      case @ostype
      when /msys|mingw|cygwin/ then "windows"
      when /darwin/ then "macos"
      when /linux-musl/ then "linux-musl"
      when /linux/ then "linux-gnu"
      when /wasi/ then "wasi"
      else
        raise Error, "no release os id for #{@ostype}"
      end
    end

    def host_arch_id
      case @arch
      when /^(x86_64|amd64|x64)$/ then "x86_64"
      when /^(aarch64|arm64)$/ then "arm64"
      when /^wasm32$/ then "wasm32"
      else
        raise Error, "no release arch id for #{@arch}"
      end
    end
  end
end
