# quic

QUIC for sysl — RFC 9000 (transport), RFC 9001 (TLS), RFC 9002 (loss detection and congestion
control) — written in sysl, with the cryptography taken from OpenSSL through the
[`openssl`](https://github.com/sysl-lang/openssl) package.

**It never touches a socket or a clock.** The caller hands it each datagram that arrived and the
current time, and it answers the datagrams to send, what happened to the connection and its streams,
and when it next wants to be woken. Whatever owns the socket — a blocking loop, an event loop, a test
with no network at all — drives it.

It is a transport. HTTP/3 and QPACK belong to the HTTP engine above it.

The design is [`docs/design.md`](docs/design.md).

**What exists so far is the codec layer, with no connection on top of it yet.** `Reader` and
`Encoder` read and write the wire format without allocating, and a read or write past the end
changes nothing (it answers `None` or `false`). Variable-length integers (RFC 9000 §16) are `u62`,
and `to_u62` range-checks a `u64` on its way in. `RangeSet` holds sorted, disjoint ranges with a
bound on how many. `ConnectionId` is up to 20 bytes held inline and can key a `Map`; `ResetToken`
compares in constant time. `transport()` gives the default transport parameters, and its comment
says where each number comes from. The tests check RFC 9000 Appendix A.1, and seeded property tests
compare the range sets with a naive model.
