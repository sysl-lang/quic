# quic — design

A QUIC transport in sysl: RFC 9000, RFC 9001, RFC 9002, and RFC 9221 (unreliable datagrams). The protocol
is written in sysl. The cryptography comes from OpenSSL through the `openssl` package
(`github.com/sysl-lang/openssl`). The library is **sans-I/O**: it never opens a socket and never reads a
clock.

These are settled and are not reopened here:

- the protocol is implemented here, and only the crypto is bound, through the `openssl` package. No
  ngtcp2, msquic or quiche;
- the library is sans-I/O;
- this is a general transport. HTTP/3 and QPACK live in avin's HTTP engine, which binds this
  package as `avin.net.quic` through `@sysl(...)`. turbine uses that engine;
- the gate is this package's own tests plus the public quic-interop-runner;
- licences are permissive only. Nothing is copied from GPL or LGPL sources, and nothing is tested
  against them.

Module root: `sh.sysl.quic`. Repo: `sysl-lang/quic`. Floor: sysl 0.21.0, the first release in which a name
bound to a whole struct is not counted as a holder of the references inside it, which the endpoint's
test for a dropped connection relies on. The probes below were run with sysl 0.20.1. OpenSSL: **3.5 or later**, because `SSL_set_quic_tls_cbs` first appears in 3.5. This
machine has 3.5.10.

---

## 1. Scope of the first release

| Feature | Recommendation | Why |
|---|---|---|
| **Client and server** | **Both** | turbine needs the server and avin's HTTP client needs the client. A `Connection` does not care which side it is: the differences are small (who sends Initial first, Retry, address validation, CID routing), and the interop runner tests each role on its own. |
| **QUIC v1 (RFC 9000)** | **Yes** | This is the protocol. |
| **Version negotiation** | **Yes**. The server sends Version Negotiation packets; the client handles them, including the downgrade check | It is cheap, required, and the runner tests it implicitly. |
| **QUIC v2 (RFC 9369) + compatible VN (RFC 9368)** | **A late item in the first release** (Q12), after the rest is green | v2 is v1 with different salts, labels and type bits, so it costs little once v1 works, and the runner has a `v2` case. It is the first thing to drop if the release must shrink. **Decision.** |
| **Retry** | **Yes**, with the server policy `Never` / `Always` / `UnderLoad(n)` | This is the server's address-validation and DoS defence. The integrity tag is one AES-128-GCM seal under a fixed key, which the package already binds. The runner has a `retry` case. |
| **Address validation tokens (NEW_TOKEN)** | **Yes** | They share their sealing code with Retry tokens. |
| **Session resumption** | **Yes** | The openssl package already binds sessions and tickets. It comes almost free and is a prerequisite for 0-RTT. Runner case `resumption`. |
| **0-RTT** | **Yes, as its own item (Q9)** | OpenSSL 3.5 gives third-party stacks `SSL_set_quic_tls_early_data_enabled`. The QUIC side is a fourth key level, remembered transport parameters, and acceptance or rejection events. HTTP/3 clients gain a round trip. Replay is the application's concern; the API marks early data as early. Runner case `zerortt`. **Decision** (it could move to a later release). |
| **Key update** | **Yes** | It is mandatory to support when the peer starts one, and the runner has a `keyupdate` case. |
| **Connection migration** | **Partial: path validation, NAT rebinding, and the server following a migrating client.** Not in the first release: active client migration, `preferred_address` | A server behind a NAT must survive rebinding (`rebind-port`, `rebind-addr`), and that needs PATH_CHALLENGE/RESPONSE, per-path anti-amplification and CID rotation, which is most of migration. Active client migration needs the caller to own several sockets, and the runner's `connectionmigration` case needs `preferred_address`. Both are a follow-up. **Decision.** |
| **DATAGRAM frames (RFC 9221)** | **Yes** | It is small: one frame type, one transport parameter, no retransmission. WebTransport and MASQUE need it, and adding it later would change the event API. |
| **ECN** | **Yes in the library; the UDP shim needs a std addition** | The library takes an ECN codepoint with each datagram and answers one for each datagram it sends. It validates ECN (RFC 9000 §13.4.2) and counts ECN in ACK frames. The shim cannot read or set TOS today: `sysl.net.UdpSocket` has no `recvmsg`/control-message path (grepped: `library/sysl/net` has only a vectored `sendmsg`). That is a std library item, not a language gap. The library defaults ECN to off until a caller marks packets. Runner case `ecn`. |
| **Congestion control** | **NewReno (RFC 9002 §7) first, then CUBIC (RFC 9438), behind one trait** | RFC 9002 gives NewReno as pseudocode, so it is the oracle-checked baseline. CUBIC is what every production stack ships, and the runner's `goodput` and `crosstraffic` cases measure it. Default: CUBIC once it lands. |
| **Pacing** | **Yes** | RFC 9002 §7.7 says SHOULD. The deadline the library answers already carries a pacing time, so the caller pays nothing extra. |
| **GSO/GRO, multipath, qlog** | **No** | GSO and GRO are shim concerns, and the API's `Transmit` already leaves room for a segment size. Multipath is not an RFC yet. qlog is optional in the runner, and SSLKEYLOGFILE is what the runner needs to decrypt its captures, so that is in. |

---

## 2. The public API

The API is shaped for two consumers: sysl programs and avin's `@sysl` bindings
(`avin/docs/content/spec/sysl-bindings.md`). That second consumer constrains the surface:

- **Integers at the boundary are 8, 16, 32 or 64 bits.** A `u62` does not cross into avin (the
  spec's own error lists the integer widths). **Stream IDs, error codes and offsets are `u64` in the
  public API**, checked to be below 2⁶² where they enter. A value outside that range is refused, never
  truncated. Inside the library the varint domain is `u62` (probe 2: `u62` arithmetic and encoding
  work).
- **Handles are `&T`**, and avin makes a class handle from a counted reference. An `Endpoint` and a
  `Connection` are each one owner's (not `&sync`), as a socket loop is.
- **Events are a payload enum of boundary types** (integers, `string`, `Buf[u8]`), which avin mirrors.
- **Bytes go in as `[]const u8` and come out into a caller's `[]u8`.** That is avin's filled-array
  copy-back, and the sysl hot path allocates nothing.
- **Addresses are opaque bytes.** The library never parses a socket address. It compares them (to
  detect migration), binds them into Retry and NEW_TOKEN tokens, and hands them back on transmit. A
  sysl caller passes the `sockaddr` bytes of a `sysl.net.Address`. An avin caller passes whatever it
  likes, up to `MAX_ADDR = 32` bytes (a `sockaddr_in6` is 28). The core therefore has no `@requires(os)`
  (`sysl.net.Address` does).
- **Time is `now: u64`, in microseconds on the caller's monotonic clock**, and only differences are
  read. `sysl.time.monotonic()` gives it. A test gives a counter.

### Configuration

```sysl
module sh.sysl.quic

import sh.sysl.openssl.{Client, Server}

enum Congestion
    NewReno
    Cubic

enum RetryPolicy
    Never
    Always
    // Send Retry once this many handshakes are in progress.
    UnderLoad(handshakes: u32)

// What this end announces in its transport parameters (RFC 9000 §18.2), plus local behaviour.
// A plain value: build one with `transport()` and change the fields.
struct Transport
    max_idle_timeout_ms: u64
    max_udp_payload_size: u64
    initial_max_data: u64
    initial_max_stream_data_bidi_local: u64
    initial_max_stream_data_bidi_remote: u64
    initial_max_stream_data_uni: u64
    initial_max_streams_bidi: u64
    initial_max_streams_uni: u64
    ack_delay_exponent: u64
    max_ack_delay_ms: u64
    active_connection_id_limit: u64
    disable_active_migration: bool
    // 0 turns DATAGRAM frames off; otherwise the largest frame this end accepts.
    max_datagram_frame_size: u64
    congestion: Congestion
    initial_rtt_ms: u64
    // ECN marking of what this end sends; reading the peer's marks needs nothing.
    ecn: bool
    // 0-RTT: a client sends early data when it resumes; a server accepts it.
    early_data: bool
end Transport

transport() -> Transport
```

`transport()`'s defaults are proposed as a 1 MiB stream window, a 16 MiB connection window, 100 bidi
and 100 uni streams, a 30 s idle timeout, a 25 ms max ack delay (the RFC default) and CUBIC. Item Q1
checks them against what the established stacks ship and states the final numbers in the docstring.

`struct Endpoint ...` and `struct Connection ...` below elide private fields (§4 lists them).

```sysl
// Everything an endpoint needs, shared read-only by every connection it makes.
struct Config
    transport: Transport
    tls: Tls
    // The length of the connection IDs this endpoint issues: 0 (client only) or 4 through 20.
    cid_len: u8
    retry: RetryPolicy
    // 32 bytes keying stateless-reset tokens (HMAC-SHA256) and token sealing (AES-256-GCM).
    // Survives restarts, so a peer's old token still validates.
    static_key: [32]u8
    versions: Buf[u32]
end Config

enum Tls
    ClientTls(of: &sync Client)
    ServerTls(of: &sync Server)

client_config(tls: &sync Client, t: Transport) -> Result[&sync Config, QuicError]
server_config(tls: &sync Server, t: Transport, static_key: []const u8) -> Result[&sync Config, QuicError]
```

**TLS configuration is the openssl package's own.** It covers trust anchors, `offer(["h3"])` for ALPN,
certificates, ticket keys, client certificates and the session cache. A QUIC user therefore configures
TLS exactly as a TLS-over-TCP user does, and nothing is duplicated. `client_config` checks the context
offers at least one ALPN protocol, which RFC 9001 §8.1 requires.

### Endpoint

```sysl
enum Ecn derives Eq
    NotEct
    Ect1
    Ect0
    Ce

// One datagram the caller is to send. The bytes are in the `out` it handed `transmit`; the
// destination address is in its `to`.
struct Transmit
    len: usize
    to_len: usize
    ecn: Ecn
    // Set when several datagrams of this size were written back to back (GSO); 0 otherwise.
    segment: usize

// A UDP port's worth of QUIC: routes datagrams to connections, answers stateless packets
// (Version Negotiation, Retry, Stateless Reset), and holds the connections.
struct Endpoint ...

endpoint(config: &sync Config) -> &Endpoint

impl Endpoint
    // A datagram arrived from `from`. It is routed, decrypted and acted on now; nothing it holds
    // is kept past the call. Malformed or unroutable datagrams are dropped, as RFC 9000 asks.
    receive(*self, now: u64, from: []const u8, ecn: Ecn, datagram: []const u8)

    // The next datagram to send, written into `out` (at least 1200 bytes; 1500 is right for
    // Ethernet) and its destination into `to` (at least MAX_ADDR). None: nothing to send now.
    // Call until None after every `receive`, `timeout` and application call.
    transmit(*self, now: u64, out: []u8, to: []u8) -> Option[Transmit]

    // When `timeout` must next be called; None when nothing is pending.
    deadline(self) -> Option[u64]
    timeout(*self, now: u64)

    // Start a client connection to `to`, authenticating `server_name`.
    connect(*self, now: u64, to: []const u8, server_name: string) -> Result[&Connection, QuicError]
    // ... resuming a session from an earlier connection (0-RTT if both ends allow it).
    connect_resumed(*self, now: u64, to: []const u8, server_name: string, session: &sync Session) -> Result[&Connection, QuicError]

    // A connection a client opened to this server, once its handshake has begun.
    accept(*self) -> Option[&Connection]

    // Connections not yet fully closed, and whether the endpoint holds any at all.
    open_connections(self) -> usize
```

A single `Endpoint` serves one socket, so one `transmit` loop drives every connection on it. Fairness
is round-robin over connections that have something to send.

### Connection

```sysl
struct Connection ...

// What `read` answers: how many bytes landed in `out`, and whether they end the stream.
struct Read
    len: usize
    fin: bool

impl Connection
    // Streams. `id` is RFC 9000's stream ID, as a u64.
    open_bidi(*self) -> Result[u64, StreamError]          // Err(Blocked) at the peer's limit
    open_uni(*self) -> Result[u64, StreamError]
    write(*self, id: u64, data: []const u8, fin: bool) -> Result[usize, StreamError]  // bytes taken
    finish(*self, id: u64) -> Result[unit, StreamError]
    read(*self, id: u64, out: []u8) -> Result[Read, StreamError]
    reset(*self, id: u64, code: u64) -> Result[unit, StreamError]          // RESET_STREAM
    stop_sending(*self, id: u64, code: u64) -> Result[unit, StreamError]   // STOP_SENDING
    // Give a stream a priority (lower is sooner; equal ones round-robin). Default 0.
    prioritize(*self, id: u64, urgency: u8) -> Result[unit, StreamError]

    // Datagrams (RFC 9221). Err(TooLarge) above the peer's max_datagram_frame_size or the path MTU.
    send_datagram(*self, data: []const u8) -> Result[unit, DatagramError]
    max_datagram(self) -> usize

    // Events, oldest first.
    poll(*self) -> Option[Event]

    // Close with an application error code. The connection drains for 3 PTO and then reports Closed.
    close(*self, code: u64, reason: string)

    // State the HTTP engine reads.
    side(self) -> Side
    alpn(self) -> Option[string]
    server_name(self) -> Option[string]
    is_established(self) -> bool
    in_early_data(self) -> bool
    session(self) -> Option[&sync Session]                // for a later connect_resumed
    stats(self) -> Stats                                  // rtt, cwnd, bytes, packets lost/sent
    peer_certificates(self) -> Result[Buf[Buf[u8]], QuicError]
```

**Mutators take `*self`.** Calling one on a `&Connection` changes the one shared object, the shape
probe 2 checked. A `Connection` keeps no back-pointer to its `Endpoint`. Datagrams for it leave
through `Endpoint.transmit`, which visits it. This avoids a reference cycle: the endpoint holds its
connections, and the application holds the same `&Connection`s. **A connection the application has
dropped but which has not yet closed is closed by the endpoint** (application code 0, immediately),
so nothing leaks while waiting on a handle nobody holds. The endpoint sees this as a count of 1 on
its own reference.

### Events

```sysl
enum Event
    // The handshake completed (1-RTT keys in both directions) — or, in 0-RTT, early data may flow.
    Connected
    EarlyDataRejected                 // the server refused 0-RTT; what was written early is resent
    HandshakeConfirmed                // HANDSHAKE_DONE seen / sent; old keys are gone
    StreamOpened(id: u64)             // the peer opened it
    Readable(id: u64)
    Writable(id: u64)                 // room again after Blocked
    StreamReset(id: u64, code: u64)   // the peer's RESET_STREAM
    StopSending(id: u64, code: u64)   // the peer asked this end to stop
    StreamsAvailable(bidi: bool)      // the peer raised a stream limit
    Datagram(data: Buf[u8])
    DatagramLost                      // one this end sent was declared lost (it is never resent)
    NewSession(session: &sync Session) // a ticket arrived; resumable from now
    Closed(why: Close)
end Event

struct Close
    by_peer: bool
    // Transport (RFC 9000 §20.1) or application code space.
    application: bool
    code: u64
    reason: string
    // IdleTimeout and StatelessReset carry code 0 and say so here.
    kind: CloseKind

enum CloseKind
    Error
    IdleTimeout
    StatelessReset
    VersionMismatch
```

`Readable` and `Writable` are edges. Each fires once per transition, and the application then calls
`read` or `write` until it gets `Blocked`. That keeps the queue bounded by the number of streams, not
the number of bytes.

### Errors

```sysl
// API misuse and configuration — the caller's own mistakes.
struct QuicError
    what: string

enum StreamError
    Blocked                           // flow control, the stream limit, or no buffered data
    UnknownStream
    WrongDirection                    // reading a send-only stream, writing a receive-only one
    Finished                          // written after fin
    Stopped(code: u64)                // the peer sent STOP_SENDING
    Reset(code: u64)                  // the peer sent RESET_STREAM
    ConnectionClosed
    OutOfRange                        // an id or code at or above 2^62

enum DatagramError
    Disabled
    TooLarge
    ConnectionClosed

// The protocol's own error space (RFC 9000 §20.1), for Close.code and internal use.
enum TransportError
    NoError
    InternalError
    ConnectionRefused
    FlowControlError
    StreamLimitError
    StreamStateError
    FinalSizeError
    FrameEncodingError
    TransportParameterError
    ConnectionIdLimitError
    ProtocolViolation
    InvalidToken
    ApplicationError
    CryptoBufferExceeded
    KeyUpdateError
    AeadLimitReached
    NoViablePath
    Crypto(alert: u8)                 // 0x0100 + alert
end TransportError
```

**Errors in the peer's packets are never `Err`.** A malformed frame closes the connection with the
right transport code and turns into `Closed`. Something that cannot be attributed to a connection is
dropped. `Err` is only ever the caller's own mistake.

---

## 3. The crypto seam

### What QUIC needs

| Need | RFC | Primitive |
|---|---|---|
| Initial secrets | 9001 §5.2 | HKDF-Extract(SHA-256, salt_v1, DCID), then HKDF-Expand-Label("client in" / "server in") |
| Packet keys from any secret | 9001 §5.1 | HKDF-Expand-Label(secret, "quic key" / "quic iv" / "quic hp"), using the suite's hash (SHA-256 or SHA-384) |
| Key update | 9001 §6 | HKDF-Expand-Label(secret, "quic ku") |
| Packet protection | 9001 §5.3 | AEAD: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 (and AES-128-CCM, which OpenSSL does not offer to QUIC by default and which is not enabled here). Called once per packet with a fresh nonce, **in place, on a caller buffer** |
| Header protection | 9001 §5.4 | AES-ECB of one 16-byte sample (AES suites); ChaCha20 with counter‖nonce = sample over 5 zero bytes |
| Retry integrity tag | 9001 §5.8 | AES-128-GCM under a fixed key and nonce, empty plaintext, the pseudo-packet as AAD |
| Retry and NEW_TOKEN tokens | 9000 §8.1 | AEAD under the endpoint's static key; the content is the address, time and ODCID |
| Stateless reset tokens | 9000 §10.3.2 | HMAC-SHA256(static_key, CID), truncated to 16 bytes |
| Random | — | CIDs, the client's first DCID, token nonces, PATH_CHALLENGE data: CSPRNG |
| TLS 1.3 handshake | 9001 §4 | OpenSSL's third-party QUIC TLS API |
| SSLKEYLOGFILE | runner | `SSL_CTX_set_keylog_callback` |

### OpenSSL's QUIC TLS API: 3.5, checked against this machine's headers

`/opt/homebrew/opt/openssl@3` is **3.5.10**. `ssl.h:2935–2940` and `core_dispatch.h:258–279` declare the
following, and `man SSL_set_quic_tls_cbs` says each was added in 3.5:

- `SSL_set_quic_tls_cbs(SSL *, const OSSL_DISPATCH *, void *arg)`: six callbacks in a dispatch table
  (ids 2001–2006). `crypto_send(buf, len, *consumed)` sends at the most recent write level;
  `crypto_recv_rcd(**buf, *len)` and `crypto_release_rcd(len)` lend one record at the current read
  level; `yield_secret(level, direction, secret, len)` (levels 0 none, 1 early, 2 handshake,
  3 application; direction 0 read, 1 write); `got_transport_params`; `alert`.
- `SSL_set_quic_tls_transport_params(SSL *, params, len)`. The buffer must outlive its sending.
- `SSL_set_quic_tls_early_data_enabled(SSL *, int)`.
- After the handshake, post-handshake CRYPTO data (NewSessionTicket) is consumed by calling
  `SSL_read` (zero bytes is fine).

OpenSSL does **not** derive QUIC packet keys. It yields TLS secrets, and this package's `crypto`
module derives keys, IVs and HP keys from them, so the suite must be known when a secret is yielded.

**Probed (p1, p3; all run under sysl 0.20.1).**

- p1: a sysl `OsslDispatch` table built from `ptr_cast(&fn)` is accepted by
  `SSL_set_quic_tls_cbs`, and the client's ClientHello leaves through `crypto_send`.
- p3: **a complete TLS 1.3 handshake between a client and a server `SSL`, entirely in memory through
  the callbacks, with ALPN, transport parameters both ways (6 and 4 bytes received) and the suite
  pinned to ChaCha20.** Both sides finished. Each yielded handshake and application secrets of
  32 bytes, and `SSL_get_current_cipher` / `SSL_get_pending_cipher` read **inside `yield_secret`**
  answered 0x1303 at every level.
- p3 also showed that CRYPTO bytes **must be queued per level**: each `crypto_send` is tagged with the
  last write level yielded, and `crypto_recv_rcd` serves only the queue of the current read level. A
  server flight spans the Initial and Handshake levels, so one undivided buffer would cross a key
  change. The QUIC CRYPTO streams are per packet-number space anyway, so this is the natural shape.

### Survey of the `openssl` package (v0.6.0, sysl floor 0.14.0)

**Already bound and used as is:**

| Need | What the package has |
|---|---|
| HKDF | `hkdf_extract(of, salt, secret)`, `hkdf_expand(of, prk, info, len)` (hmac.sysl:194, :202), SHA-256/384 (`Digest`) |
| HMAC | `hmac(of, key, msg)`, `hmac_begin` streaming (hmac.sysl) |
| One-shot AEAD | `aead_seal` / `aead_open` for `Aes128Gcm`, `Aes256Gcm`, `ChaCha20Poly1305` (aead.sysl), which suits the Retry tag and tokens: rare, small, allocating is fine |
| TLS configuration | `Client` (trust, `offer` ALPN, versions), `Server` (`present`, `offer`, session cache, tickets, ticket keys, client certificates), `Session` + `resume`, `client_hello` / `accept_paused` for SNI-based certificate choice, `peer_certificates`, `export_keying_material`, `Error` |
| Constant-time compare, wipe | `equal`, `wipe` (digest.sysl:140, :151) |

**Missing. These are work items for the openssl package (O1, O2), not reasons to vendor:**

1. **`QuicTls`**, a `&T` with `Drop` over one `SSL` wired with `SSL_set_quic_tls_cbs`:
   ```sysl
   quic_client(of: &sync Client, host: string, params: []const u8) -> Result[&QuicTls, Error]
   quic_server(of: &sync Server, params: []const u8) -> Result[&QuicTls, Error]
   impl QuicTls
       provide(*self, level: Level, crypto: []const u8)   // CRYPTO bytes received at a level, in order
       advance(*self) -> Result[Step, Error]               // SSL_do_handshake; SSL_read(0) afterwards
       poll(*self) -> Option[TlsEvent]                     // what the callbacks produced, in order
       suite(self) -> Option[Suite]                        // Aes128GcmSha256 | Aes256GcmSha384 | ChaCha20Poly1305Sha256
       early_data(*self, on: bool) -> Result[unit, Error]
       early_data_accepted(self) -> Option[bool]
       alpn(self) -> Option[string]
       session(self) -> Option[&sync Session]
       resume(*self, s: &sync Session) -> Result[unit, Error]
       peer_certificates(self) -> Result[Buf[Buf[u8]], Error]
   enum Level
       Initial
       Early
       Handshake
       Application
   enum TlsEvent
       Secret(level: Level, write: bool, secret: Buf[u8])
       Send(level: Level, data: Buf[u8])
       PeerParams(data: Buf[u8])
       Alert(code: u8)
   ```
   The callbacks only append to queues on the `QuicTls`; QUIC reads them after `advance`. The
   transport-parameter bytes are copied into the `QuicTls` so they outlive the handshake, which is
   the lifetime the API asks for. The callbacks reach the object through `arg`, the object's own
   address, taken by a `(*self)` method (probe 2). `crypto_recv_rcd` lends a pointer into the
   object's own per-level queue, which the compiler accepts (p3). Secrets are wiped on drop.
2. **A keyed, reusable AEAD that works in place**: `aead_key(cipher, key) -> Result[&AeadKey, Error]`,
   `seal_in_place(*self, nonce, aad, buf: []u8, body: usize) -> Result[unit, Error]` (the tag goes
   after `body`), and `open_in_place(*self, nonce, aad, buf: []u8) -> Result[Option[usize], Error]`.
   Each keeps one `EVP_CIPHER_CTX` keyed once and re-initialised with only the IV per packet. The
   existing `aead_seal` allocates a context and a `Buf` per call, which is too much at a packet rate.
3. **Header-protection mask**: `hp_key(cipher, key) -> Result[&HpKey, Error]` and
   `mask(*self, sample: []const u8, out: []u8)` (5 bytes), over `EVP_aes_128_ecb` / `EVP_aes_256_ecb`
   (no padding) and `EVP_chacha20`. The header has all three (`evp.h:1056, 1087, 1166`). Not bound yet.
4. **`hkdf_expand_label(of, secret, label, context, len)`**, RFC 8446 §7.1. It is TLS 1.3's and not
   QUIC's, so it belongs beside `hkdf_expand`.
5. **`random_bytes(out: []u8) -> Result[unit, Error]`** over `RAND_bytes` (`rand.h:63`). Not bound.
6. **`Client.keylog` / `Server.keylog`**: `SSL_CTX_set_keylog_callback` (`ssl.h:964`), appending
   NSS key-log lines to a caller-named file, for SSLKEYLOGFILE.
7. **`Server.max_early_data`**: `SSL_CTX_set_max_early_data` (`ssl.h:972`), for 0-RTT tickets. QUIC
   requires the 0xffffffff sentinel, which `SSL_set_quic_tls_early_data_enabled` sets per connection.
8. A cleanup found while probing. `pick` (openssl.sysl:1233) hands OpenSSL a pointer laundered
   through an integer (`ptr_cast(usize(list) + i + 1)`). The language's spelling for "this callback
   keeps what it is handed" is `@keeps` on the function-pointer type's parameter (memory.md "A call
   through a function pointer borrows every argument"). Probe p4 shows that
   `*extern(**u8, @keeps *u8) -> i32` accepts the pattern, where the unmarked type refuses it with
   `'pick' keeps its parameter 'arg' (it is stored in '*out'), and its address is taken`. So
   `ctx_set_alpn_select_cb`'s type should mark the parameter, and the cast should go.

Items 1–7 make **openssl 0.7.0**. This package depends on **openssl 0.7.1**, the same surface with
the `*const` externs sysl 0.21.0 asks for.

---

## 4. Internals

### Module layout

```
quic/
  sysl.hocon                     package sh.sysl.quic; depends on openssl 0.7.x
  sh/sysl/quic/
    quic.sysl                    public facade: Config, Transport, Endpoint, Connection, Event, errors
    varint.sysl                  RFC 9000 §16 encode/decode over a Cursor
    cursor.sysl                  Reader over []const u8 / Encoder over []u8: bounds-checked, no allocation
    ranges.sysl                  RangeSet: sorted disjoint [lo, hi] of u62, bounded
    cid.sysl                     ConnectionId (≤20 bytes inline), issuance, retirement, reset tokens
    packet.sysl                  long/short headers, coalescing, packet-number encode/decode (§17, A.2/A.3)
    frame.sysl                   every RFC 9000 §19 frame + DATAGRAM: decode to Frame, encode from parts
    params.sysl                  transport parameters codec and validation (§18)
    crypto.sysl                  Initial secrets, Keys per level, protect/unprotect, key update, Retry tag
    tls.sysl                     adapter over openssl.QuicTls: levels ↔ spaces, CRYPTO streams
    token.sysl                   Retry / NEW_TOKEN sealing and validation
    space.sysl                   PacketSpace: pn counter, received RangeSet, ack state, sent list
    recovery.sysl                RTT estimator, loss detection, PTO (RFC 9002 §5–6, appendix A)
    congestion.sysl              trait Controller; NewReno (§7, appendix B); Cubic (RFC 9438); Pacer
    flow.sysl                    connection- and stream-level credit, window growth
    stream.sysl                  SendStream / RecvStream state machines (§3), reassembly
    streams.sysl                 stream table, id allocation, limits, scheduling
    path.sysl                    paths: address, validation, anti-amplification, MTU, ECN state
    conn.sysl                    Connection: the state machine tying it all together
    endpoint.sysl                Endpoint: routing, VN, Retry, stateless reset, accept queue
    sim/                         test-only network simulator (module sh.sysl.quic.sim)
  bin/
    interop.sysl                 the quic-interop-runner endpoint (UDP shim + hq-interop)
    echo.sysl                    a small example client/server over sysl.net.UdpSocket
  interop/Dockerfile             runner image
  docs/design.md
```

Only `crypto`, `tls` and `token` import `sh.sysl.openssl`. Nothing outside `bin/` imports `sysl.net`,
`sysl.time` or `sysl.fs`.

### Codec

- **`Reader`** is a `[]const u8` with a position. `u8()`, `u16()`, `u32()`, `varint() -> Option[u62]`
  and `bytes(n) -> Option[[]const u8]` answer `None` past the end. Nothing traps on hostile input.
  Each frame decoder is `decode(r: *Reader) -> Result[Frame, TransportError]` (FRAME_ENCODING_ERROR
  on short input).
- **`Frame`** is a payload enum whose STREAM, CRYPTO, DATAGRAM and reason fields are `[]const u8` views
  into the datagram. A frame lives only within `Endpoint.receive`, and data that must outlast it is
  copied into a stream's buffer. `decoded_data_is_a_view_of_the_input` (`tests_frame`) pins that the
  payload views the datagram, and decoding allocates nothing per frame (`SYSL_COUNT_BYTES` is flat
  from one decode to 10⁵).
- **`Encoder`** is a `[]u8` with a position and a limit. (Not `Writer`, which is the prelude's
  formatting sink and would be hidden from every `impl Display` in the module.) Packet assembly reserves the header,
  `max(pn_len, 4)` packet-number bytes and the 16-byte tag, and fills frames up to the limit. The
  length field is written as a two-byte varint and back-patched. AEAD then works in place, and header
  protection is applied last.
- **Packet numbers.** Encoded at the smallest length that is unambiguous given the largest acked
  (§17.1). Decoded with the RFC's A.3 algorithm. Both are oracle-tested with the RFC's examples.
- **Coalescing.** Initial + Handshake + 1-RTT go in one datagram while the handshake runs. A client's
  Initial datagram is padded to 1200 bytes, as is any datagram carrying a client Initial.

### Spaces, ACKs, recovery

```sysl
enum SpaceId
    Initial
    Handshake
    Data

struct SentPacket
    pn: u62
    time: u64
    size: u32
    ack_eliciting: bool
    in_flight: bool
    // What to resend if lost, as small records rather than bytes.
    frames: Buf[Sent]

enum Sent
    StreamData(id: u62, offset: u62, len: u32, fin: bool)
    CryptoData(offset: u62, len: u32)
    MaxData
    MaxStreamData(id: u62)
    MaxStreams(bidi: bool)
    ResetStream(id: u62)
    StopSending(id: u62)
    NewConnectionId(seq: u62)
    RetireConnectionId(seq: u62)
    HandshakeDone
    NewToken(index: u32)
    PathResponse
    Ack(largest: u62)               // for ack-of-ack bookkeeping only
end Sent

struct PacketSpace
    next_pn: u62
    largest_acked: Option[u62]
    sent: Deque[SentPacket]          // ordered by pn; acked entries removed from the front
    received: RangeSet               // pns received, for ACK frames (≤ 32 ranges kept)
    largest_received_time: u64
    ack_eliciting_unacked: u32
    ack_deadline: Option[u64]
    ecn_counts: [3]u64
    loss_time: Option[u64]
    crypto_send: SendBuffer
    crypto_recv: Reassembly
    keys: Option[DirectionalKeys]    // read and write; discarded per RFC 9001 §4.9
end PacketSpace
```

**Retransmission is by frame, not by packet.** A lost packet's `Sent` records mark ranges of streams
and the CRYPTO stream as pending again, or mark flags (MAX_DATA, …) for resending with fresh values.
This is RFC 9000 §13.3, and it is what quinn and ngtcp2 do.

**Recovery is RFC 9002 Appendix A, transcribed function by function** (`on_packet_sent`,
`on_ack_received`, `update_rtt`, `detect_and_remove_lost_packets`, `set_loss_detection_timer`,
`on_loss_detection_timeout`). Each function's tests use the appendix's own state as the oracle. The
packet threshold is 3, the time threshold 9/8, the granularity 1 ms, and the initial RTT is the
`Transport` value (333 ms by default, per §6.2.2).

```sysl
trait Controller
    on_sent(*self, now: u64, bytes: u64)
    on_acked(*self, now: u64, sent_time: u64, bytes: u64, rtt: &Rtt)
    on_congestion(*self, now: u64, sent_time: u64, persistent: bool)
    on_ecn_ce(*self, now: u64, sent_time: u64)
    window(self) -> u64
    in_recovery(self, sent_time: u64) -> bool
```

`NewReno` follows Appendix B. `Cubic` follows RFC 9438, with HyStart++ (RFC 9406) as a separate later
item. The `Pacer` is a token bucket at `1.25 × cwnd / smoothed_rtt`, with a burst of 10 datagrams. The
connection holds `&Controller`, and probe 2 showed a trait object held and mutated through `*self`.

**Anti-amplification.** Until a path is validated, the server sends at most 3× the bytes received on
it (§8.1). This is a counter per path, checked in `transmit`. The simulator asserts it on every
datagram.

### Streams and flow control

```sysl
struct SendStream
    buffer: Deque[u8]                // unacked application bytes, starting at `base`
    base: u62
    written: u62                     // next offset the application writes
    pending: RangeSet                // to (re)send
    acked: RangeSet
    fin: FinState
    max_data: u62                    // peer's MAX_STREAM_DATA
    state: SendState                 // Ready Send DataSent ResetSent DataRecvd ResetRecvd

struct RecvStream
    window: Buf[u8]                  // ring of the flow-control window, indexed from `read`
    read: u62
    received: RangeSet
    final_size: Option[u62]
    max_data: u62                    // what this end advertised
    state: RecvState                 // Recv SizeKnown DataRecvd ResetRecvd DataRead ResetRead
```

- **Receive memory is bounded by the advertised window.** Reassembly writes into a ring the size of
  the stream window, at `offset − read`, so out-of-order data costs nothing extra.
- **The stream table** is a slab (`Buf[StreamSlot]`) indexed through `Map[u64, u32]`, plus a send
  queue per urgency (round-robin within a level), matching RFC 9218's model so HTTP/3 priorities map
  directly.
- **Flow control.** MAX_DATA and MAX_STREAM_DATA are sent when the consumed share passes half the
  window. Window auto-tuning (doubling up to a cap when the window is consumed within 2 RTT) is item
  Q6. Final-size and limit violations close the connection with FLOW_CONTROL_ERROR, FINAL_SIZE_ERROR
  or STREAM_LIMIT_ERROR.

### Endpoint

- **Routing.** `Map[ConnectionId, u32]` maps every CID this end issued to a connection slot. The
  server's initial DCID is mapped as well, until the handshake completes. A short-header packet's
  DCID is read at `cid_len`. A packet that routes nowhere and is big enough draws a Stateless Reset
  (§10.3), rate-limited and always smaller than the packet that caused it.
- **New connections.** Only an Initial of at least 1200 bytes with a supported version creates one.
  An unsupported version gets Version Negotiation. The Retry policy decides between Retry and
  accepting. Tokens are AEAD-sealed (address, issue time, ODCID) under `static_key`.
- **Timers.** Each connection computes its own deadline: the minimum of the loss/PTO timer, the ACK
  delay, idle, pacing, draining and key discard. The endpoint keeps
  `Heap[(u64, u32 slot, u32 generation)]` and skips stale entries lazily. `deadline()` is the heap top.
- **Closing.** In the closing state, the connection repeats CONNECTION_CLOSE in reply to incoming
  packets, rate-limited. In the draining state it sends nothing. After 3 PTO the slot is freed and
  `Closed` has been queued.

---

## 5. Test strategy

1. **RFC oracles, as `sysl test` cases**:
   - RFC 9000 A.1: varint examples (`0xc2197c5eff14e88c` = 151 288 809 941 952 652, etc. Probe 2
     already encodes that one correctly). A.2/A.3: packet-number encoding and decoding examples.
   - RFC 9001 Appendix A, **every byte**: A.1 keys (client/server initial secret, key, iv, hp), A.2 the
     client Initial (protected packet byte for byte), A.3 the server Initial, A.4 the Retry packet's
     integrity tag, A.5 the ChaCha20-Poly1305 short-header packet (key-update secret, HP mask,
     protected packet).
   - RFC 9002 Appendix A/B: RTT samples, loss declaration, PTO backoff, NewReno window transitions.
   - RFC 9369 Appendix A for v2 (Q12).
   - **Each vector is mutated once** (one byte flipped) to show the test can fail, per the bindings
     rule.
2. **Codec**: a round trip for every frame and header type, plus decoding random and truncated bytes
   (a seeded `sysl.rand.Rng`, 10⁵ inputs a run), which must answer an error and never trap.
3. **Simulated network** (`sh.sysl.quic.sim`). Two or more `Endpoint`s, a virtual clock, and a seeded
   RNG. Each directed link has delay, jitter, loss rate, reorder probability, duplication,
   corruption, a bandwidth with a drop-tail queue, blackhole windows, and address rebinding. The loop
   advances the clock to the earliest of all deadlines and link deliveries, so it is deterministic: a
   failing seed is printed and replays exactly. Properties checked on every run:
   - all stream bytes are delivered intact and in order;
   - every `Event` sequence is legal (no `Readable` after the stream is finished, etc.);
   - the server sends no more than 3× the bytes received before validation;
   - no datagram is over the path MTU, and every client Initial datagram is at least 1200 bytes;
   - memory is bounded: buffered bytes never exceed the windows;
   - a connection closes within the idle timeout after its peer vanishes.
   Scenarios: the handshake under 0–30 % loss in each direction; loss of each individual handshake
   datagram in turn; 10 MB transfer under loss and reordering; Retry; VN; key update in flight;
   resumption and 0-RTT, accepted and rejected; NAT rebinding mid-transfer; 1000 concurrent streams;
   stateless reset; idle timeout; corruption.
4. **Self-interop over real UDP.** `bin/echo.sysl`, client against server on loopback, in a test
   with both sockets bound to port 0 and the kernel's choice read back, so parallel test runs never
   collide. Several streams (one many times its flow-control window, one empty), DATAGRAM frames and
   a clean close at both ends; every wait is bounded and a timeout fails with what was still owed.
5. **ASan**: `SYSL_EXTRA_CFLAGS="-fsanitize=address -g" sysl test .`, with instrumentation confirmed
   by the runner's `instrumented:` line, gating every item that touches `crypto`, `tls` or the
   codec.
6. **quic-interop-runner** (Apache-2.0; github.com/quic-interop/quic-interop-runner).
   - **The UDP shim** is `bin/interop.sysl`. It reads the runner's environment (`ROLE`, `TESTCASE`,
     `REQUESTS`, `SSLKEYLOGFILE`, `QLOGDIR`) and serves `/www` or fetches into `/downloads` over
     **hq-interop** (HTTP/0.9: `GET /path\r\n`, response = file, fin), using `/certs/cert.pem` and
     `/certs/priv.key` on port 443. An unsupported test case exits 127, as the runner expects. Its
     loop is the whole sans-I/O contract in about 150 lines: `recv_from` with a timeout equal to
     `deadline − now`, `receive`, `transmit` until `None`, `send_to`, and `timeout` when the deadline
     passes.
   - **The image**: `FROM martenseemann/quic-network-simulator-endpoint`, holding the Linux build
     of `bin/interop` and **OpenSSL ≥ 3.5**. The endpoint base image's distribution ships an older
     OpenSSL, so the Dockerfile builds 3.5 from the release tarball, or takes it from a distribution
     that ships it (Debian 13). The `run_endpoint.sh` entry follows the runner's template.
   - **This needs sysl to build for Linux** (`aarch64-linux` / `x86_64-linux` are listed targets, but
     the binary must link a Linux libssl). The machine has Docker but no `tshark`, which the runner
     needs for its checks. See Decisions.
   - **Peers**, all permissively licensed (each item re-checks the licence before adding a peer):
     quic-go (MIT), quinn (MIT/Apache-2.0), ngtcp2 (MIT), quiche (BSD-2), msquic (MIT), picoquic (MIT),
     neqo (MIT/Apache-2.0), aioquic (BSD-3), lsquic (MIT), s2n-quic (Apache-2.0), xquic (Apache-2.0),
     mvfst (MIT), go-x-net (BSD-3). **Excluded for their licences:** kwik (LGPL-3.0) and haproxy
     (GPL-2.0). Being tested against is not copying, but the rule says never test against them, so
     they are left out.
   - **Cases**, in order of item: handshake, transfer, multiplexing, chacha20, retry, ipv6,
     handshakeloss, transferloss, handshakecorruption, transfercorruption, blackhole, longrtt,
     amplificationlimit → (Q9) keyupdate, resumption, zerortt → (Q10) rebind-port, rebind-addr →
     (Q11) ecn, goodput, crosstraffic → (Q12) v2. `connectionmigration` and `http3` are expected to
     be unsupported: the first needs `preferred_address`, and HTTP/3 is avin's. The interop gate is
     **every supported case green against quic-go, quinn, ngtcp2 and quiche in both roles**, with
     the other peers reported.

---

## 6. Staged implementation plan

Each item is one agent's deliverable in its own worktree off `dev`, with its gate. Marshal kinds:
`package-test`, `package-asan`, plus `interop` for runner runs. The `openssl` items happen in
`~/dev/sysl-lang/openssl`.

| # | Item | Depends | Gate |
|---|---|---|---|
| **O1** | openssl: keyed in-place AEAD (`AeadKey`), HP mask (`HpKey`), `hkdf_expand_label`, `random_bytes` | — | package tests: RFC 8446 `HkdfLabel` cases, RFC 9001 A.1 HP mask derived independently, AEAD in-place equal to the one-shot `aead_seal` for all three ciphers; every vector mutated; ASan |
| **O2** | openssl: `QuicTls` (callbacks, per-level queues, suite, params, ALPN, resumption, early data), keylog callback, `max_early_data`, the `@keeps` cleanup of `pick` | — | package tests: an in-memory client↔server handshake (p3 grown up) for all three suites; resumption; 0-RTT accepted and rejected; an alert on a bad certificate; ASan. **Tag openssl 0.7.0** |
| **Q1** | repo skeleton, `sysl.hocon`, `cursor`, `varint`, `ranges`, `cid`, `Transport` defaults | — | `sysl test .`: RFC 9000 A.1; RangeSet property tests (seeded) |
| **Q2** | `packet` (headers, PN encode/decode, coalescing), `frame` (all frames + DATAGRAM), `params` | Q1 | RFC 9000 A.2/A.3; round trip of every frame; 10⁵ random/truncated inputs with no trap; ASan |
| **Q3** | `crypto`: Initial secrets, key derivation, packet protect/unprotect, header protection, key update derivation, Retry tag; `token` | Q2, O1 | **RFC 9001 A.1–A.5 byte for byte**, each mutated; ASan |
| **Q4** | `tls` adapter, `space`, ACK generation, Connection handshake path, `sim` v1 (lossless) | Q3, O2 | client↔server handshake in the simulator for all three suites; transport parameters validated; HANDSHAKE_DONE; key discard |
| **Q5** | `recovery`, `congestion` (NewReno + Pacer), anti-amplification, PTO probes | Q4 | RFC 9002 appendix oracles; the handshake under loss of each datagram in turn and 0–30 % random loss; the anti-amplification assertion; packets that arrive before their keys (a Handshake packet reordered ahead of the ServerHello) are buffered, not dropped (RFC 9001 §5.7) |
| **Q6** | `stream`, `streams`, `flow`, the full `Connection` stream API and events, window auto-tuning | Q5 | 10 MB under loss and reordering; 1000 streams; reset/stop_sending/final-size edge cases; flow-control violation closes; event legality |
| **Q7** | `endpoint`: routing, CID issue/retire, VN, Retry policy, NEW_TOKEN, stateless reset, idle, closing/draining, DATAGRAM frames | Q6 | simulator: VN, Retry, a stateless reset after server state loss, idle close, datagrams; self-interop over loopback UDP (`bin/echo`) |
| **Q8** | `bin/interop.sysl`, `interop/Dockerfile`, a script running the runner | Q7, **Linux build** | runner: handshake, transfer, multiplexing, chacha20, retry, ipv6, *loss, *corruption, blackhole, longrtt, amplificationlimit green against quic-go, quinn, ngtcp2 and quiche, both roles |
| **Q9** | key update (both initiating and responding), resumption, 0-RTT end to end | Q8 | simulator scenarios; runner keyupdate, resumption, zerortt |
| **Q10** | paths: PATH_CHALLENGE/RESPONSE, NAT rebinding, per-path amplification and RTT reset, CID rotation on migration | Q8 | simulator rebinding mid-transfer; runner rebind-port, rebind-addr |
| **Q11** | ECN (validation, ACK_ECN, CE reaction), CUBIC as default, ECN in the shim | Q8, **std: UdpSocket recvmsg/TOS** | simulator CE marking; runner ecn, goodput, crosstraffic |
| **Q12** | QUIC v2 + compatible version negotiation | Q8 | RFC 9369 Appendix A; runner v2 |
| **Q13** | a measured performance pass (in-place crypto proven allocation-free with `SYSL_COUNT_ALLOCS`, throughput on loopback against a baseline) and release: README, docs, GitHub release with test counts and the ASan result, a row in `github-profile` | all | full `sysl test .` + ASan + a final runner run; tag v0.1.0 |

O1 and O2 run in parallel with Q1 and Q2. Q9, Q10, Q11 and Q12 are independent of each other once Q8
is green.

---

## 7. Language gaps

**None found that the design would need a workaround for.** Each shape the design relies on was built
and run under sysl 0.20.1. Probes are in the session scratchpad
(`/Users/ed/.claude/tmp/claude-501/s/864545823442/scratchpad/qc1/p1…p4`):

| Probe | What it settles | Result |
|---|---|---|
| p1 | `OSSL_DISPATCH` as a sysl struct `(i32, *u8)` filled with `ptr_cast(&callback)`; `SSL_set_quic_tls_cbs` accepts it; callbacks reach sysl state through `arg` | `cbs: 1`, ClientHello sent, WANT_READ |
| p2 | `u62` varint encoding (RFC 9000 A.1 8-byte example correct); a `Drop` type held as `&T` handing its own address to C through a `(*self)` method; `Map[u64, &Conn]`; a `&Trait` controller mutated through `*self`; a payload `Event` enum carrying `Buf[u8]` and `string` | all printed as expected; drops ran once each |
| p3 | a full TLS 1.3 handshake through the QUIC callbacks in memory, per-level CRYPTO queues, `crypto_recv_rcd` lending a pointer into the object's own queue, the suite read in `yield_secret` | both ends `done true true`, suite 0x1303 |
| p4 | a callback writing back a pointer it was handed | unmarked: `error: 'pick' keeps its parameter 'arg' (it is stored in '*out'), and its address is taken — a call through a function pointer sees no body…`; with `*extern(**u8, @keeps *u8) -> i32`: builds and runs. **Not a gap**: `@keeps` is the documented spelling. The openssl package predates or missed it (O2 cleans it up) |

**Boundary notes, which are not sysl gaps:**

- avin's `@sysl` boundary crosses integers of 8, 16, 32 and 64 bits only, so the public API says
  `u64` where the protocol's domain is `u62`, with a range check at entry
  (`StreamError.OutOfRange`). If avin learns arbitrary-width integers, the API could say `u62`.
  That is a note for the avin session, not something for this package to work around.
- `sysl.net.UdpSocket` has no `recvmsg` with control messages, so ECN (and later IP_PKTINFO and
  GSO/GRO) cannot be done from the shim. That is a std library item, filed against sysl and blocking
  Q11 only.
