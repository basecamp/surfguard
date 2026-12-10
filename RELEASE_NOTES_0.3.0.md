# Surfguard 0.3.0

Surfguard 0.3.0 lets an application deny networks of its own. Every public API now accepts a `Surfguard::Policy` as `policy:`, so an application can refuse publicly addressed destinations that its own infrastructure trusts, such as its own hosts behind a firewall.

```ruby
OUTBOUND = Surfguard::Policy.default.deny(*DENIED_NETWORKS)
DISCOVERY = OUTBOUND.iana_special_use

Surfguard.resolve_public_ips(host, policy: OUTBOUND)
```

`Surfguard::Policy.default` and `Surfguard::Policy.iana_special_use` judge exactly as the `:default` and `:iana_special_use` symbols do, and the symbols still work. `deny` and `iana_special_use` each return a new frozen policy, and calls accumulate in any order. A denied network is refused ahead of every other rule, including as the IPv4 address embedded in a NAT64 or SIIT translation. `deny` accepts `address/length` strings and `IPAddr` networks and raises `ArgumentError` for anything else. Build policies once, from trusted configuration.

The built-in policies are unchanged: 0.3.0 refuses no address that 0.2.0 admitted unless the caller denies it. Ruby and Go both test against `conformance/denied.json`, so they reach the same verdicts for denied networks under both policies.

Surfguard still requires Ruby 3.4.5 or newer and has no runtime dependencies. A Rust implementation now lives under `rust/`; it versions independently and is not in this gem.
