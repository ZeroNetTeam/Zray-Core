# Psiphon client in Zray-Core

Enable the optional zero-runtime/psiphon feature in the embedding client,
or build the CLI with cargo build --locked -p zray-cli --features psiphon.
The release workflow enables this feature explicitly on its packaged CLI. A
feature-off build can still parse the configuration, but rejects attempts
to open a Psiphon connection. The outbound carries TCP; UDP is not tunneled.
For an already-running local companion app, configure an ordinary socks
outbound instead. Native psiphon/aether outbounds reject legacy address/port
settings rather than quietly dropping them.

Supply a trusted embedded server entry (or a list) in serverEntries. For
remote-only bootstrap, set remoteServerListUrls and
serverEntrySignaturePublicKey. Bootstrap rejects an unsigned or wrongly
signed downloaded entry, limits response bytes and deadlines, and uses the
configured SOCKS5 or HTTP CONNECT upstream for all request/redirect dials.
Explicit embedded entries are preferred; a background server-list refresh
is not part of this port. Do not put private server entries or credentials
into issue reports, command logs, or public test fixtures.

The implemented carriers are SSH, OSSH, TLS-OSSH, plain and HTTPS unfronted
meek, and HTTP/HTTPS fronted meek. Fronted HTTPS verifies the configured
fronting hostname and trust chain. An explicitly configured private trust
anchor is available to embedding callers only. Unfronted HTTPS and TLS-OSSH
do not authenticate the outer self-signed certificate; the pinned inner
SSH host key authenticates the actual Psiphon server. Fronting arrangements
that require a distinct verified name, certificate pins, or ticket
obfuscation are not covered by the default carrier.

Tactics are opt-in. Where the entry advertises a compatible meek tactics
endpoint, the client sends a bounded, sealed round trip before dialing. The
reply can shorten the configured establishment deadline and set bounded OSSH
padding. A failed or missing tactics request does not block the connection.
An explicit tacticsUrl must be HTTPS. The port does not persist dynamic
tactics or server lists across application restarts.

Each active runtime has its own cached clients. Connections to the same
configuration share a tunnel and canceling a dial releases its channel
slot. Idle ownership is bounded and removed on runtime shutdown. An explicit
server policy refusal is not retried on a new tunnel.

The port does not implement QUIC-OSSH or fronted meek over QUIC,
Shadowsocks-OSSH, TapDance/Conjure or in-proxy transports, the custom Psiphon
split-tunnel SSH channel, server-driven OSL/alerts, or OSSH seed/prefix
transform variants. Session-ticket meek entries currently follow the
ordinary HTTPS meek carrier; the specialized ticket mechanism is not
implemented.

Run the deterministic tests:

    cargo test --locked -p zero-psiphon --features test-util --lib
    cargo test --locked -p zero-runtime --features psiphon --test psiphon_outbound

The opt-in real-server tests require a localhost Psiphon server and HTTP
origin and must not be aimed at deployed or public servers. The documented
reference revision is upstream Psiphon Labs psiphon-tunnel-core
5709017dd1624b8f2f4c1585604458ef75656a12.

## Upstream attribution

The Rust port follows the wire behavior of
[Psiphon Labs psiphon-tunnel-core](https://github.com/Psiphon-Labs/psiphon-tunnel-core/tree/5709017dd1624b8f2f4c1585604458ef75656a12).
The reference meek client and obfuscator are copyright 2015 Psiphon Inc.;
the reference tactics implementation is copyright 2018 Psiphon Inc. Their
source headers license those files under GPL version 3 or later. The pinned
Go implementation is used as an external compatibility oracle and is not
included in this repository. See the repository's LICENSE for Zray-Core.
