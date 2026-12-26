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
