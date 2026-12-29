# frozen_string_literal: true

# Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
# All rights reserved.
# This file is a part of tamatebako

# rubocop:disable Metrics/MethodLength, Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity

module TebakoRelease
  module Oci
    # The spec 38 §2 destination grammar: `tfs+oci://<host>[:port]/<repo>`.
    # The host is always explicit (there is no canonical OCI host); the
    # repo is lowercase-only per the distribution grammar. A selector
    # (`:tag` / `@digest`) is refused here — the publisher derives its
    # artifact tags (spec 38 §3).
    class Repo
      COMPONENT = /\A[a-z0-9]+(?:(?:__|[._-])[a-z0-9]+)*\z/
      LOOPBACK_SCHEME_ENV = "TEBAKO_OCI_LOOPBACK_SCHEME"

      attr_reader :host, :repo

      def self.parse(url, env: ENV)
        value = url.to_s.strip
        unless value.start_with?("tfs+oci://")
          raise Invalid, "Invalid: the OCI destination must be tfs+oci://<host>/<repo> " \
                         "(the host is always explicit — there is no canonical OCI host), got #{url.inspect}"
        end

        rest = value.delete_prefix("tfs+oci://")
        host, repo = rest.split("/", 2)
        raise Invalid, "Invalid: the OCI destination #{url.inspect} names no registry host" if host.nil? || host.empty?
        raise Invalid, "Invalid: the OCI destination #{url.inspect} carries no repository" if repo.nil? || repo.empty?
        if repo.include?(":") || repo.include?("@")
          raise Invalid, "Invalid: the OCI destination #{url.inspect} carries a tag/digest selector — " \
                         "OCI_REPO names a repository only; artifact tags derive per spec 38 §3"
        end

        repo.split("/").each do |component|
          unless component.match?(COMPONENT)
            raise Invalid, "Invalid: the OCI repository #{repo.inspect} is not lowercase distribution-grammar " \
                           "components (spec 38 §2)"
          end
        end
        new(host: host, repo: repo, env: env)
      end

      def initialize(host:, repo:, env: ENV)
        @host = host
        @repo = repo
        @env = env
      end

      def scheme
        self.class.scheme_for(@host, env: @env)
      end

      def to_s
        "tfs+oci://#{@host}/#{@repo}"
      end

      # spec 38 §8: remote hosts are always https; loopback defaults to
      # plain HTTP (the test/local carve-out) and selects TLS with
      # TEBAKO_OCI_LOOPBACK_SCHEME=https. Any other value is named.
      def self.scheme_for(host, env: ENV)
        return "https" unless loopback_host?(host)

        raw = env[LOOPBACK_SCHEME_ENV]
        return "http" if raw.nil?

        trimmed = raw.to_s.strip
        return "http" if trimmed.casecmp?("http")
        return "https" if trimmed.casecmp?("https")

        raise OciLoopbackSchemeInvalid,
              "OciLoopbackSchemeInvalid: #{LOOPBACK_SCHEME_ENV}=#{raw.inspect} is malformed — accepted: `http` " \
              "(the loopback carve-out default) or `https` (TLS on a loopback registry); refusing"
      end

      def self.loopback_host?(host)
        name = bare_host(host.to_s)
        down = name.downcase
        return true if ["localhost", "::1"].include?(down)
        return true if down.match?(/\A127\.\d{1,3}\.\d{1,3}\.\d{1,3}\z/)

        false
      end

      def self.bare_host(host)
        return host[1...host.index("]")] if host.start_with?("[") && host.include?("]")

        if host.count(":") == 1
          idx = host.rindex(":")
          return host[0...idx] if host[(idx + 1)..].match?(/\A\d+\z/)
        end
        host
      end

      def self.url_host(url)
        rest = url.split("://", 2)[1] || url
        rest.split("/", 2)[0]
      end

      def self.urlencode(value)
        value.to_s.bytes.map do |b|
          if b.between?(65, 90) || b.between?(97, 122) || b.between?(48, 57) ||
             [45, 46, 95, 126].include?(b)
            b.chr
          else
            format("%%%02X", b)
          end
        end.join
      end
    end
  end
end

# rubocop:enable Metrics/MethodLength, Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity
