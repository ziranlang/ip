#include "wire.h"
#include <zx.h>

static int ascii_arg(Value v, char *out, int cap) {
  if (!zxv_is_string(v) || zx_length(v) >= cap) {
    return 0;
  }
  int n = zx_length(v);
  for (int i = 0; i < n; i++) {
    int c = zx_char_code(v, i);
    if (c < 1 || c > 127) {
      return 0;
    }
    out[i] = (char)c;
  }
  out[n] = 0;
  return 1;
}

static int integer_arg(Value v) {
  if (!zxv_is_number(v)) {
    return -1;
  }
  double x = zxv_as_number(v);
  return x >= 0 && x <= 65535 && (int)x == x ? (int)x : -1;
}

static Value encoded(WirePacket *p, int n) {
  if (n < 0 || n > WIRE_LIMIT) {
    return zx_null();
  }
  char text[WIRE_LIMIT * 2 + 1];
  for (int i = 0; i < n; i++) {
    int b = p->data[i];
    text[i * 2] = "0123456789abcdef"[b / 16];
    text[i * 2 + 1] = "0123456789abcdef"[b % 16];
  }
  text[2 * n] = 0;
  return zxv_string(text);
}

static Value query(Value mode, Value args) {
  WirePacket p;
  char host[256], parameter[360];
  int kind = integer_arg(mode);
  if (!ascii_arg(zx_get(args, 0), host, 256)) {
    return zx_null();
  }
  int type = integer_arg(zx_get(args, 1)),
      id = kind == 0 ? integer_arg(zx_get(args, 2)) : 0;
  int n = wire_dns(&p, host, type, id, kind == 1);
  if (kind == 2) {
    return n >= 0 && wire_doh(&p, parameter, 360) > 0 ? zxv_string(parameter)
                                                      : zx_null();
  }
  return encoded(&p, n);
}

static Value answer(Value hex, Value id, Value index) {
  WirePacket p;
  char input[WIRE_LIMIT * 2 + 1], out[256];
  if (!ascii_arg(hex, input, WIRE_LIMIT * 2 + 1)) {
    return zx_null();
  }
  p.n = 0;
  wire_hex(&p, input);
  return wire_answer(&p, integer_arg(id), integer_arg(index), out) > 0 ? zxv_string(out)
                                                                       : zx_null();
}

static Value publish(Value topic, Value hex, Value retain) {
  WirePacket p;
  char name[WIRE_LIMIT + 1], data[WIRE_LIMIT * 2 + 1];
  if (!ascii_arg(topic, name, WIRE_LIMIT + 1) ||
      !ascii_arg(hex, data, WIRE_LIMIT * 2 + 1)) {
    return zx_null();
  }
  int n = wire_mqtt(&p, name, data, zxv_truth(retain));
  return encoded(&p, n);
}

static Value packet(Value kind, Value args) {
  WirePacket p;
  char text[513];
  int op = integer_arg(kind), n = -1;
  if (op == 4) {
    n = wire_sftp(&p, integer_arg(zx_get(args, 0)));
    return encoded(&p, n);
  }
  if (!ascii_arg(zx_get(args, 0), text, 513)) {
    return zx_null();
  }
  if (op == 0) {
    n = wire_ntp(&p, text);
  }
  if (op == 1 || op == 2) {
    n = wire_stun(&p, text, op == 2);
  }
  if (op == 3) {
    n = wire_line(&p, "SSH-2.0-", text, 255, 1);
  }
  if (op == 5) {
    n = wire_line(&p, "EHLO ", text, 512, 1);
  }
  if (op == 6) {
    n = wire_line(&p, "USER ", text, 255, 1);
  }
  if (op == 7) {
    for (int i = 0; text[i]; i++) {
      int c = text[i];
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
            (c >= 'A' && c <= 'Z'))) {
        return zx_null();
      }
    }
    if (!*text) {
      return zx_null();
    }
    p.n = 0;
    wire_text(&p, text);
    wire_text(&p, " CAPABILITY\r\n");
    n = p.n;
  }
  return encoded(&p, n);
}

static void zx_module_init(void) {
  zxv_type_source(
      "export declare const Wire: { dns(name: string, type: number, id: number): "
      "string | null; mdns(name: string, type: number): string | null; doh(name: "
      "string, type: number): string | null; answer(packet: string, id: number, index: "
      "number): string | null; mqtt(topic: string, hex: string, retain: boolean): "
      "string | null; ntp(timestamp: string): string | null; stun(transaction: "
      "string): string | null; turn(transaction: string): string | null; ssh(software: "
      "string): string | null; sftp(version: number): string | null; smtp(domain: "
      "string): string | null; pop3(user: string): string | null; imap(tag: string): "
      "string | null; };\n");
  zxv_export(
      "Wire",
      zx_props("dns", zxv_bind(query, zxv_number(0)), "mdns",
               zxv_bind(query, zxv_number(1)), "doh", zxv_bind(query, zxv_number(2)),
               "answer", zxv_callback(answer), "mqtt", zxv_callback(publish), "ntp",
               zxv_bind(packet, zxv_number(0)), "stun", zxv_bind(packet, zxv_number(1)),
               "turn", zxv_bind(packet, zxv_number(2)), "ssh",
               zxv_bind(packet, zxv_number(3)), "sftp", zxv_bind(packet, zxv_number(4)),
               "smtp", zxv_bind(packet, zxv_number(5)), "pop3",
               zxv_bind(packet, zxv_number(6)), "imap",
               zxv_bind(packet, zxv_number(7))));
}
