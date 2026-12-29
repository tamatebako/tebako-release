# frozen_string_literal: true

# Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
# All rights reserved.
# This file is a part of tamatebako

# rubocop:disable Metrics/MethodLength, Metrics/AbcSize, Metrics/CyclomaticComplexity

module TebakoRelease
  module Oci
    # The distribution-spec Bearer challenge parse (spec 38 §6) — a port
    # of crates/tebako-oci/src/auth.rs: Bearer scheme and quoted
    # key="value" pairs, case-insensitive and order-free.
    module Challenge
      Parsed = Struct.new(:realm, :service, :scope, keyword_init: true)

      module_function

      def parse(header)
        rest = header.to_s
        loop do
          split = split_scheme(rest)
          return nil if split.nil?

          scheme, tail = split
          return parse_bearer_params(tail) if scheme.casecmp?("bearer")

          next_scheme = find_next_scheme(tail)
          return nil if next_scheme.nil?

          rest = next_scheme
        end
      end

      def split_scheme(header)
        trimmed = header.lstrip
        end_index = trimmed.index(/\s/) || trimmed.length
        scheme = trimmed[0...end_index]
        tail = trimmed[end_index..]
        return nil if scheme.empty?
        return nil unless scheme.match?(/\A[A-Za-z0-9.-]+\z/)

        [scheme, tail]
      end

      def find_next_scheme(params)
        quoted = false
        index = 0
        while index < params.length
          char = params[index]
          if char == '"'
            quoted = !quoted
          elsif char == "," && !quoted
            candidate = params[(index + 1)..].lstrip
            split = split_scheme(candidate)
            if split
              tail = split[1].lstrip
              return candidate unless tail.start_with?("=")
            end
          end
          index += 1
        end
        nil
      end

      def parse_bearer_params(params)
        realm = nil
        service = nil
        scope = nil
        rest = params.strip
        until rest.empty?
          split = rest.split("=", 2)
          if split.length < 2
            raise OciTokenChallengeInvalid,
                  "OciTokenChallengeInvalid: malformed Bearer parameter '#{rest}'"
          end

          key = split[0].strip
          tail = split[1].lstrip
          unless tail.start_with?('"')
            raise OciTokenChallengeInvalid, "OciTokenChallengeInvalid: the Bearer #{key} value is not quoted"
          end

          tail = tail[1..]
          end_index = tail.index('"')
          raise OciTokenChallengeInvalid, "OciTokenChallengeInvalid: unterminated Bearer #{key} value" if end_index.nil?

          value = tail[0...end_index]
          case key.downcase
          when "realm" then realm = value
          when "service" then service = value
          when "scope" then scope = value
          end
          rest = tail[(end_index + 1)..].lstrip.sub(/\A,\s*/, "").lstrip
        end
        raise OciTokenChallengeInvalid, "OciTokenChallengeInvalid: the Bearer challenge carries no realm" if realm.nil?

        Parsed.new(realm: realm, service: service, scope: scope)
      end
    end
  end
end

# rubocop:enable Metrics/MethodLength, Metrics/AbcSize, Metrics/CyclomaticComplexity
