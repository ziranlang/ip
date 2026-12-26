#include "ip.h"
#include <zx.h>

static int literal(Value text, char out[50]) {
  if (!zxv_is_string(text) || zx_length(text) > 49) {
    return 0;
  }
  int n = zx_length(text);
  for (int i = 0; i < n; i++) {
    int c = zx_char_code(text, i);
    if (c < 1 || c > 127) {
      return 0;
    }
    out[i] = (char)c;
  }
  out[n] = 0;
  return n;
}

static Value canonical(Value network, Value args) {
  char input[50], out[50];
  ZiranIp ip;
  int n = literal(zx_get(args, 0), input), bits = -1;
  if (zxv_truth(network)) {
    bits = ip_network(input, n, &ip);
    if (bits < 0) {
      return zx_null();
    }
  } else if (!ip_parse(input, n, &ip)) {
    return zx_null();
  }
  ip_format(&ip, out);
  if (bits >= 0) {
    int i = 0;
    while (out[i]) {
      i++;
    }
    out[i++] = '/';
    int digits = ip_digits(out + i, bits, 10);
    out[i + digits] = 0;
  }
  return zxv_string(out);
}

static Value contains(Value ctx, Value args) {
  (void)ctx;
  char input[50];
  ZiranIp net, ip;
  int n = literal(zx_get(args, 0), input);
  int bits = ip_network(input, n, &net);
  n = literal(zx_get(args, 1), input);
  if (bits < 0 || !ip_parse(input, n, &ip) || net.size != ip.size) {
    return zx_bool(0);
  }
  for (int i = 0; i < bits; i++) {
    if ((net.bytes[i / 8] ^ ip.bytes[i / 8]) & (128 >> (i % 8))) {
      return zx_bool(0);
    }
  }
  return zx_bool(1);
}

static void zx_module_init(void) {
  zxv_type_source(
      "export declare const Ip: { address(text: string): string | null; network(cidr: "
      "string): string | null; contains(cidr: string, address: string): boolean; };\n");
  zxv_export("Ip", zx_props("address", zxv_bind(canonical, zx_bool(0)), "network",
                            zxv_bind(canonical, zx_bool(1)), "contains",
                            zxv_bind(contains, zx_null())));
}
