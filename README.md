# IP address notation

Import `Ip` from `ziran/ip/ip.c`. Use `Ip.address("2001:0DB8::1")` to get
`2001:db8::1`. `Ip.network("192.0.2.129/25")` returns `192.0.2.128/25`.
Both return null for malformed input. `Ip.contains(network, address)` returns
false on malformed input or differing families. All operations are offline.

The C99 header stores network-order bytes. Literals follow RFC 3986 §3.2.2,
without URI brackets, zone IDs or DNS. Rendering follows RFC 5952 §4 and
uses dotted decimal for IPv4-mapped addresses. Prefix lengths use unsigned
decimal with no redundant zeros (RFC 4291 §2.3 and RFC 4632 §3.1).

Ziran HTTP validates request authorities and WebSocket restricts private
hosts. Neither provides general CIDR operations. lwIP 2.2.1 (BSD-3-Clause)
provides transport addresses but ip4addr_aton also accepts legacy abbreviated,
hexadecimal and octal forms. This strict parser uses fixed-size arrays and
needs no stack configuration or libc network functions. The SDK compares
it against Python ipaddress in `node tests/coverage/run.ts ip` and provides
six clients under `examples/core/ip`.

## Network messages

`ziran/ip/wire` exposes `Wire` to C99, JavaScript, TypeScript, Java, Lua and
Python. See `examples/module-libraries/entries/ip_wire` in the SDK. Functions
return lowercase packet hex for `tcpip`, or null on invalid input. `doh` returns
the unpadded `dns` GET parameter. `answer` returns a string for the selected
zero-based IN A, AAAA, PTR or CNAME record. Match the response peer, question,
owner and transaction before using a result. No resolver cache is implied.

- `dns(name, type, id)`, `mdns(name, type)` and `doh(name, type)` encode one
  ASCII question. `answer(hex, id, index)` follows backward pointers and
  rejects cycles, truncation and error replies. Use type 12 for DNS-SD browsing.
- `ntp(timestamp)` accepts an eight-byte NTP timestamp in hex. `stun(id)` and
  `turn(id)` use a caller-generated random 12-byte transaction in hex for a
  Binding request and an initial UDP Allocate request respectively.
- `mqtt(topic, hex, retain)` writes a QoS 0 PUBLISH with an ASCII topic.
- `ssh(software)`, `sftp(3)`, `smtp(domain)`, `imap(tag)` and `pop3(user)`
  encode the identification line, INIT, EHLO, CAPABILITY and USER. Validate
  protocol-specific identifiers before use. Only single-line tokens are accepted.

These codecs build messages up to 1500 bytes. The caller owns connection
state, authentication, transport, clocks and retries. Never use an initial
handshake message as evidence of an authenticated session.

The existing `ip.h` formats address answers. We compared c-ares (MIT) and
Eclipse Paho Embedded C (EPL/EDL) with the raw-packet interface. This C99
implementation follows RFCs 1035, 6762, 6763, 8484, 5905, 8489, 8656, 4253,
5321, 9051 and 1939, the SFTP v3 draft and MQTT 3.1.1 directly. It needs no
resolver runtime, platform sockets, allocator or external client library.
Run `cc -std=c99 tests/wire.c -o "$TMPDIR/wire-test" && "$TMPDIR/wire-test"`.
