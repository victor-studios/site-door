# frozen_string_literal: true

require_relative "lib/site_door"

Gem::Specification.new do |spec|
  spec.name = "site_door"
  spec.version = SiteDoor::VERSION
  spec.authors = ["Victor Studios"]
  spec.summary = "Let AI agents use your existing backend safely: MCP tool calls over HTTP, HMAC-signed users, signed change events with an outbox."
  spec.description = "One dependency-free file that gives a Rails or Rack app an MCP tools endpoint with a signed user on each call, and a signed change-event outbox. Same wire format as the Node, Python and PHP packages."
  spec.homepage = "https://github.com/victor-studios/site-door"
  spec.license = "Apache-2.0"
  spec.required_ruby_version = ">= 3.1"
  spec.metadata = {
    "source_code_uri" => "https://github.com/victor-studios/site-door/tree/main/packages/ruby",
    "changelog_uri" => "https://github.com/victor-studios/site-door/blob/main/CHANGELOG.md",
    "bug_tracker_uri" => "https://github.com/victor-studios/site-door/issues",
    "rubygems_mfa_required" => "true",
  }
  spec.files = ["lib/site_door.rb", "README.md", "LICENSE"]
  spec.require_paths = ["lib"]
end
