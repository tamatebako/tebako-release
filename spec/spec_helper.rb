# frozen_string_literal: true

require "tmpdir"

REPO_ROOT = File.expand_path("..", __dir__).freeze

require "tebako_release"
require_relative "support/spec_adapter"
require_relative "support/scripted_transport"

# The machinery's spec-time factory identity: the ruby factory's grammar
# and env names (the ported suites assert against them unchanged), the
# fixture contract card, and the spec adapter's canned policy table.
TebakoRelease.configure(
  repo: "tamatebako/tebako-runtime-ruby",
  language: "ruby",
  title_prefix: "Tebako runtime packages",
  contract_yml: File.join(REPO_ROOT, "spec", "fixtures", "contract.yml"),
  adapter: SpecAdapter.new
)

RSpec.configure do |config|
  config.disable_monkey_patching!
  config.expect_with :rspec do |expectations|
    expectations.syntax = :expect
  end
  config.mock_with :rspec do |mocks|
    mocks.verify_partial_doubles = true
  end
  # The zot TLS acceptance (:oci) needs the pinned zot binary downloaded
  # and a loopback registry spawned; run it on demand with
  # TEBAKO_OCI_ACCEPTANCE=1 (the default suite stays hermetic).
  config.filter_run_excluding :oci unless ENV["TEBAKO_OCI_ACCEPTANCE"] == "1"
end
