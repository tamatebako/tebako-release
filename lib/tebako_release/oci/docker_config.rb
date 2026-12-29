# frozen_string_literal: true

# Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
# All rights reserved.
# This file is a part of tamatebako

# rubocop:disable Metrics/MethodLength

require "base64"
require "json"
require "pathname"

module TebakoRelease
  module Oci
    # The spec 38 §6 tier-3 credential fallback: static `auths[<host>]`
    # entries from `$DOCKER_CONFIG/config.json` (default
    # `~/.docker/config.json`). `credHelpers`/`credsStore` entries covering
    # a host are refused by name (helpers are shell-outs); a malformed
    # config is named, never silently skipped.
    class DockerConfig
      Credential = Struct.new(:user_pass, :klass, keyword_init: true)

      def initialize(env: ENV)
        @env = env
        @loaded = false
        @config = nil
      end

      # The static `user:pass` pair for the registry host, or nil
      # (anonymous). Raises the named helper/malformed classes.
      def credential_for(host)
        config = load_config
        return nil if config.nil?

        entry = config[:auths][host]
        return Credential.new(user_pass: entry, klass: "token:docker-config:#{host}") if entry

        helper = credential_helper(config, host)
        if helper
          raise DockerCredentialHelperUnsupported,
                "DockerCredentialHelperUnsupported: the docker config answers '#{host}' through the '#{helper}' " \
                "credential helper — helpers are shell-outs, forbidden by the no-shell-outs law; move the token " \
                "into a static auths entry"
        end
        nil
      end

      # A foreign token realm's credential: only that host's own static
      # entry (spec 38 §6's confinement — helpers and cross-host fallback
      # never answer).
      def realm_credential_for(host)
        config = load_config
        entry = config && config[:auths][host]
        return Credential.new(user_pass: entry, klass: "token:docker-config:#{host}") if entry

        nil
      end

      private

      def credential_helper(config, host)
        return config[:cred_helpers][host] if config[:cred_helpers].key?(host)
        return config[:creds_store] if config[:creds_store] && !config[:creds_store].empty?

        nil
      end

      def config_path
        dir = @env["DOCKER_CONFIG"]
        return Pathname.new(dir).join("config.json") if dir && !dir.empty?

        home = @env["HOME"] || @env["USERPROFILE"]
        return nil if home.nil? || home.empty?

        Pathname.new(home).join(".docker", "config.json")
      end

      def load_config
        return @config if @loaded

        @loaded = true
        path = config_path
        return @config = nil if path.nil? || !path.file?

        @config = parse_config(path)
      end

      def parse_config(path)
        doc = JSON.parse(path.read)
        raise DockerConfigMalformed, malformed(path, "the config is not a JSON object") unless doc.is_a?(Hash)

        {
          auths: parse_auths(doc, path),
          cred_helpers: parse_cred_helpers(doc),
          creds_store: doc["credsStore"].is_a?(String) ? doc["credsStore"] : nil
        }
      rescue JSON::ParserError, SystemCallError => e
        raise DockerConfigMalformed, malformed(path, e.message)
      end

      def parse_auths(doc, path)
        raw = doc["auths"]
        return {} unless raw.is_a?(Hash)

        raw.each_with_object({}) do |(key, entry), out|
          next unless entry.is_a?(Hash) && entry["auth"].is_a?(String)

          decoded = decode_auth(key, entry["auth"], path)
          out[normalize_auth_key(key)] = decoded
        end
      end

      def decode_auth(key, auth, path)
        decoded = Base64.strict_decode64(auth)
        return decoded if decoded.include?(":")

        raise DockerConfigMalformed, malformed(path, "auths[#{key}].auth is not a base64 'user:password' pair")
      rescue ArgumentError
        raise DockerConfigMalformed, malformed(path, "auths[#{key}].auth is not valid base64")
      end

      def parse_cred_helpers(doc)
        raw = doc["credHelpers"]
        return {} unless raw.is_a?(Hash)

        raw.each_with_object({}) do |(key, helper), out|
          out[normalize_auth_key(key)] = helper if helper.is_a?(String)
        end
      end

      # Docker's own spellings (`https://index.docker.io/v1/`) reduce to
      # the host[:port] authority.
      def normalize_auth_key(key)
        bare = key.to_s.split("://", 2).last.to_s
        bare.split("/", 2)[0].to_s
      end

      def malformed(path, reason)
        "DockerConfigMalformed: cannot parse #{path}: #{reason}"
      end
    end
  end
end

# rubocop:enable Metrics/MethodLength
