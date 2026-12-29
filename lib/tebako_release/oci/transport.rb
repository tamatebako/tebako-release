# frozen_string_literal: true

# Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
# All rights reserved.
# This file is a part of tamatebako

# rubocop:disable Metrics/MethodLength, Metrics/AbcSize

require "net/http"
require "openssl"
require "uri"

module TebakoRelease
  module Oci
    # One buffered HTTP response behind the client's seam (the specs
    # script responses through the same object).
    class Response
      attr_reader :status, :headers, :body

      def initialize(status:, headers: {}, body: "")
        @status = status
        @headers = headers.to_h { |key, value| [key.to_s.downcase, value.to_s] }
        @body = body.to_s
      end

      def header(name)
        @headers[name.to_s.downcase]
      end
    end

    # The transport seam: `request(method, url, headers:, body:)` returns
    # a Response. Specs inject a scripted stand-in; production rides
    # Net::HTTP with https-only policy (the caller enforces the scheme)
    # and the spec 38 §8 TLS roots: system store + additive
    # TEBAKO_EXTRA_CA.
    class Transport
      EXTRA_CA_ENV = "TEBAKO_EXTRA_CA"
      OPEN_TIMEOUT = 30
      IO_TIMEOUT = 600

      def initialize(env: ENV)
        @env = env
      end

      def request(method, url, headers: {}, body: nil)
        uri = URI.parse(url)
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == "https"
        configure_tls(http) if http.use_ssl?
        http.open_timeout = OPEN_TIMEOUT
        http.read_timeout = IO_TIMEOUT
        http.write_timeout = IO_TIMEOUT
        response = http.start { |conn| conn.request(build_request(method, uri, headers, body)) }
        Response.new(status: response.code.to_i, headers: response.each_header.to_h, body: response.body.to_s)
      rescue Net::OpenTimeout, Net::ReadTimeout, Net::WriteTimeout, OpenSSL::SSL::SSLError,
             SystemCallError, SocketError, IOError, URI::InvalidURIError => e
        raise TransportError, "OciTransport: #{method.to_s.upcase} #{url} failed: #{e.class}: #{e.message}"
      end

      private

      # The spec 38 §8 roots: webpki/system default paths plus the
      # internal CA named by TEBAKO_EXTRA_CA (the self-hosted registry
      # case). Peer verification is never disabled.
      def configure_tls(http)
        store = OpenSSL::X509::Store.new
        store.set_default_paths
        extra = @env[EXTRA_CA_ENV].to_s.strip
        unless extra.empty?
          begin
            store.add_file(extra)
          rescue OpenSSL::X509::StoreError => e
            raise Error, "#{EXTRA_CA_ENV}=#{extra.inspect} cannot be loaded as a CA bundle: #{e.message}"
          end
        end
        http.cert_store = store
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER
      end

      def build_request(method, uri, headers, body)
        klass = { get: Net::HTTP::Get, post: Net::HTTP::Post, put: Net::HTTP::Put }.fetch(method.to_sym) do
          raise Error, "unsupported OCI HTTP method #{method.inspect}"
        end
        request = klass.new(uri)
        headers.each { |key, value| request[key] = value unless value.nil? }
        request.body = body unless body.nil?
        request
      end
    end
  end
end

# rubocop:enable Metrics/MethodLength, Metrics/AbcSize
