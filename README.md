# quic

QUIC for sysl — RFC 9000 (transport), RFC 9001 (TLS), RFC 9002 (loss detection and congestion
control) — written in sysl, with the cryptography taken from OpenSSL through the
[`openssl`](https://github.com/sysl-lang/openssl) package.

**It never touches a socket or a clock.** The caller hands it each datagram that arrived and the
current time, and it answers the datagrams to send, what happened to the connection and its streams,
and when it next wants to be woken. Whatever owns the socket — a blocking loop, an event loop, a test
with no network at all — drives it.

It is a transport. HTTP/3 and QPACK belong to the HTTP engine above it.

**Nothing is built yet.** The design is [`docs/design.md`](docs/design.md).
