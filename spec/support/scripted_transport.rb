# frozen_string_literal: true

require "tebako_release"

# The OCI HTTP seam the specs script: each expected request carries a
# method + URL matcher and a canned response; every request is recorded
# so the bearer dance, blob uploads and manifest placement are assertable
# (the Rust MockHttp idiom, ported).
class ScriptedTransport
  Step = Struct.new(:http_method, :matcher, :response, keyword_init: true)

  attr_reader :requests

  def initialize
    @steps = []
    @requests = []
  end

  def expect(method, matcher, status:, headers: {}, body: "")
    @steps << Step.new(http_method: method.to_sym,
                       matcher: matcher,
                       response: TebakoRelease::Oci::Response.new(status: status, headers: headers, body: body))
    self
  end

  def request(method, url, headers: {}, body: nil) # rubocop:disable Metrics/AbcSize
    @requests << { method: method.to_sym, url: url, headers: headers, body: body }
    step = @steps.shift
    raise "unexpected OCI request #{method.to_sym.upcase} #{url}" if step.nil?
    unless step.http_method == method.to_sym && matches?(step.matcher, url)
      raise "expected #{step.http_method.to_s.upcase} #{step.matcher.inspect}, got #{method.to_sym.upcase} #{url}"
    end

    step.response
  end

  def pending?
    !@steps.empty?
  end

  def matches?(matcher, url)
    case matcher
    when Regexp then matcher.match?(url)
    when Proc then matcher.call(url)
    else url.include?(matcher.to_s)
    end
  end
end

class StubCredentials
  def initialize(registry: nil, realm: nil)
    @registry = registry
    @realm = realm
  end

  def credential_for(_host)
    @registry
  end

  def realm_credential_for(_host)
    @realm
  end

  def self.pair(user_pass, klass = "token:docker-config:registry.example")
    TebakoRelease::Oci::DockerConfig::Credential.new(user_pass: user_pass, klass: klass)
  end
end
