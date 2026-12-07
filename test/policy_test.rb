# frozen_string_literal: true

require_relative "test_helper"
require_relative "support/conformance"
require "resolv"
if ENV["SURFGUARD_INSTALLED_SUITE"]
  require "surfguard"
else
  require_relative "../lib/surfguard"
end

class PolicyTest < Minitest::Test
  OURS = "93.184.215.0/24"
  OUR_HOST = "93.184.215.14"
  PUBLIC_HOST = "93.184.216.34"

  def test_conformance_corpus_verdicts_hold_for_policy_objects
    %w[boundaries blocked allowed].each do |file|
      Conformance.cases(file).each do |entry|
        label, input, verdicts = entry.fetch_values("label", "input", "policies")
        Surfguard::POLICIES.each do |name|
          assert_equal verdicts.fetch(name.to_s) == "blocked",
            Surfguard.blocked_address?(input, policy: Surfguard::Policy.public_send(name)),
            "#{file}: expected #{label} (#{input}) to be #{verdicts.fetch(name.to_s)} under Policy.#{name}"
        end
      end
    end
  end

  def test_conformance_denied_networks
    Conformance.cases("denied").each do |entry|
      label, deny, input, verdicts = entry.fetch_values("label", "deny", "input", "policies")
      Surfguard::POLICIES.each do |name|
        verdict = verdicts.fetch(name.to_s)
        policy = Surfguard::Policy.public_send(name).deny(*deny)
        assert_equal verdict == "blocked", Surfguard.blocked_address?(input, policy: policy),
          "expected #{label} (#{input}) to be #{verdict} under #{name} denying #{deny.join(", ")}"
      end
    end
  end

  def test_every_api_refuses_a_denied_network
    policy = Surfguard::Policy.default.deny(OURS)

    stub_getaddresses("ours.example" => [ OUR_HOST ]) do
      assert_equal [], Surfguard.resolve_public_ips("ours.example", policy: policy)
      refute Surfguard.resolvable_public_ip?("https://ours.example/", policy: policy)
      assert_raises(Surfguard::Violation) { Surfguard.enforce_public_ip("https://ours.example/", policy: policy) }
      assert_nil Surfguard.resolve_public_ip("https://ours.example/", policy: policy)
      assert Surfguard.blocked_address?(OUR_HOST, policy: policy)
    end
  end

  def test_every_api_admits_a_public_address_outside_the_denied_networks
    policy = Surfguard::Policy.default.deny(OURS)

    stub_getaddresses("public.example" => [ PUBLIC_HOST ]) do
      assert_equal [ PUBLIC_HOST ], Surfguard.resolve_public_ips("public.example", policy: policy)
      assert Surfguard.resolvable_public_ip?("https://public.example/", policy: policy)
      assert_nil Surfguard.enforce_public_ip("https://public.example/", policy: policy)
      assert_equal PUBLIC_HOST, Surfguard.resolve_public_ip("https://public.example/", policy: policy)
      refute Surfguard.blocked_address?(PUBLIC_HOST, policy: policy)
    end
  end

  def test_a_denied_answer_drops_out_of_the_plural_result
    policy = Surfguard::Policy.default.deny(OURS)

    stub_getaddresses("mixed.example" => [ OUR_HOST, PUBLIC_HOST ]) do
      assert_equal [ PUBLIC_HOST ], Surfguard.resolve_public_ips("mixed.example", policy: policy)
      assert_nil Surfguard.resolve_public_ip("https://mixed.example/", policy: policy)
    end
  end

  def test_denies_accumulate_in_any_order
    a = Surfguard::Policy.default.deny(OURS).iana_special_use.deny("2606:2800:21f::/48")
    b = Surfguard::Policy.iana_special_use.deny("2606:2800:21f::/48", OURS)

    [ OUR_HOST, "2606:2800:21f::1", "192.31.196.1", PUBLIC_HOST ].each do |address|
      assert_equal Surfguard.blocked_address?(address, policy: a),
        Surfguard.blocked_address?(address, policy: b), address
    end
    assert Surfguard.blocked_address?(OUR_HOST, policy: a)
    assert Surfguard.blocked_address?("192.31.196.1", policy: a)
  end

  def test_a_derivation_leaves_its_receiver_unchanged
    policy = Surfguard::Policy.default
    policy.deny(OURS)
    policy.iana_special_use

    refute Surfguard.blocked_address?(OUR_HOST, policy: policy)
    refute Surfguard.blocked_address?("192.31.196.1", policy: policy)
  end

  def test_policies_are_frozen
    assert_predicate Surfguard::Policy.default, :frozen?
    assert_predicate Surfguard::Policy.iana_special_use, :frozen?
    assert_predicate Surfguard::Policy.default.deny(OURS), :frozen?
  end

  def test_policies_are_built_only_by_derivation
    assert_raises(NoMethodError) { Surfguard::Policy.new }
  end

  def test_an_unfrozen_copy_is_an_unknown_policy
    error = assert_raises(ArgumentError) do
      Surfguard.blocked_address?(OUR_HOST, policy: Surfguard::Policy.default.deny(OURS).dup)
    end
    assert_equal "unknown policy", error.message
  end

  def test_deny_accepts_an_ipaddr
    policy = Surfguard::Policy.default.deny(IPAddr.new(OURS))

    assert Surfguard.blocked_address?(OUR_HOST, policy: policy)
  end

  def test_deny_refuses_what_is_not_a_network
    [
      "not a network", "93.184.215.0/33", "fe80::/64%eth0", "fe80::1%eth0/64", "", nil, 93, Object.new,
      "93.184.215.14", "93.184.215.0/255.255.255.0", "[2606:2800:21f::]/48", " 93.184.215.0/24"
    ].each do |network|
      error = assert_raises(ArgumentError, network.inspect) { Surfguard::Policy.default.deny(network) }
      assert_equal "invalid network", error.message
      assert_nil error.cause
    end
  end

  private
    def stub_getaddresses(map)
      original = Resolv.method(:getaddresses)
      Resolv.define_singleton_method(:getaddresses) { |host| map.fetch(host, []) }
      yield
    ensure
      Resolv.define_singleton_method(:getaddresses, original)
    end
end
