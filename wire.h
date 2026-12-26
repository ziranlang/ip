#ifndef ZIRAN_WIRE_H
#define ZIRAN_WIRE_H
#include "ip.h"

/* Bounded message builders. n < 0 is sticky: callers must discard the packet. */
#define WIRE_LIMIT 1500

typedef struct {
  unsigned char data[WIRE_LIMIT];
  int n;
} WirePacket;

static inline void wire_byte(WirePacket *p, int b) {
  if (p->n < 0 || p->n >= WIRE_LIMIT) {
    p->n = -1;
    return;
  }
  p->data[p->n++] = (unsigned char)b;
}

static inline void wire_short(WirePacket *p, int v) {
  wire_byte(p, v / 256);
  wire_byte(p, v % 256);
}

static inline int wire_u16(const unsigned char *b) {
  return b[0] * 256 + b[1];
}

static inline void wire_text(WirePacket *p, const char *s) {
  while (*s && p->n >= 0) {
    wire_byte(p, *s++);
  }
}

static inline int wire_hex_digit(int c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

static inline void wire_hex(WirePacket *p, const char *s) {
  while (*s && p->n >= 0) {
    int a = wire_hex_digit(s[0]), b = wire_hex_digit(s[1]);
    if (a < 0 || b < 0) {
      p->n = -1;
      return;
    }
    wire_byte(p, a * 16 + b);
    s += 2;
  }
}

static inline int wire_dns(WirePacket *p, const char *host, int type, int id,
                           int multicast) {
  p->n = 0;
  if (id < 0 || id > 65535 || type < 1 || type > 65535 || !*host) {
    return -1;
  }
  wire_short(p, multicast ? 0 : id);
  wire_short(p, multicast ? 0 : 256);
  wire_short(p, 1);
  for (int i = 0; i < 6; i++) {
    wire_byte(p, 0);
  }
  if (host[0] == '.' && !host[1]) {
    host++;
  }
  while (*host) {
    int n = 0;
    while (host[n] && host[n] != '.') {
      if (n == 63 || host[n] < 33 || host[n] > 126 || host[n] == '\\') {
        return -1;
      }
      n++;
    }
    if (!n || p->n + 1 + n + 1 > 267) {
      return -1;
    }
    wire_byte(p, n);
    for (int j = 0; j < n; j++) {
      wire_byte(p, *host++);
    }
    if (*host) {
      host++;
    }
  }
  wire_byte(p, 0);
  wire_short(p, type);
  wire_short(p, 1);
  return p->n;
}

/* RFC 8484 section 4.1 GET parameter, without base64 padding. */
static inline int wire_doh(const WirePacket *p, char *out, int cap) {
  const char *alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  if (p->n < 1 || p->n > WIRE_LIMIT || cap < 1 + (p->n * 8 + 5) / 6) {
    return -1;
  }
  int n = 0, buffer = 0, bits = 0;
  for (int i = 0; i < p->n; i++) {
    buffer = buffer * 256 + p->data[i];
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out[n++] = alphabet[buffer >> bits];
      buffer &= (1 << bits) - 1;
    }
  }
  if (bits) {
    out[n++] = alphabet[buffer << (6 - bits)];
  }
  out[n] = 0;
  return n;
}

/* Expand a DNS name in a packet. Pointers must refer to an earlier label.
 * Reduce the traversal limit on each jump to reject overlapping cycles. */
static inline int wire_name(const unsigned char *b, int size, int at, char *out) {
  int n = 0, end = -1, limit = size;
  while (at >= 12 && at < limit) {
    int len = b[at++];
    if (!len) {
      out[n] = 0;
      return end < 0 ? at : end;
    }
    if (len >= 192) {
      if (at >= limit) {
        return -1;
      }
      if (end < 0) {
        end = at + 1;
      }
      limit = at - 1;
      at = (len - 192) * 256 + b[at];
      continue;
    }
    if (len > 63 || len > limit - at || n + len + (n ? 1 : 0) > 253) {
      return -1;
    }
    if (n) {
      out[n++] = '.';
    }
    for (int i = 0; i < len; i++) {
      int c = b[at++];
      if (c < 32 || c > 126 || c == '.' || c == '\\') {
        return -1;
      }
      out[n++] = (char)c;
    }
  }
  return -1;
}

/* Read one IN answer by index. Return its type, or -1 for unsupported data.
 * This is a packet decoder. A resolver must also match the query and peer. */
static inline int wire_answer(const WirePacket *p, int id, int index, char out[256]) {
  const unsigned char *b = p->data;
  int n = p->n, at = 12;
  if (n < 12 || n > WIRE_LIMIT || wire_u16(b) != id || (b[2] & 250) != 128 ||
      (b[3] & 15) || index < 0 || index >= wire_u16(b + 6)) {
    return -1;
  }
  for (int i = 0; i < wire_u16(b + 4); i++) {
    at = wire_name(b, n, at, out);
    if (at < 0 || at > n - 4) {
      return -1;
    }
    at += 4;
  }
  for (int i = 0; i <= index; i++) {
    at = wire_name(b, n, at, out);
    if (at < 0 || at > n - 10) {
      return -1;
    }
    int type = wire_u16(b + at), cls = wire_u16(b + at + 2) & 32767,
        len = wire_u16(b + at + 8);
    at += 10;
    if (len > n - at) {
      return -1;
    }
    if (i < index) {
      at += len;
      continue;
    }
    if (cls != 1) {
      return -1;
    }
    if (type == 5 || type == 12) {
      return wire_name(b, n, at, out) == at + len ? type : -1;
    }
    if ((type == 1 && len == 4) || (type == 28 && len == 16)) {
      ZiranIp ip;
      ip.size = len;
      for (int k = 0; k < len; k++) {
        ip.bytes[k] = b[at + k];
      }
      ip_format(&ip, out);
      return type;
    }
    return -1;
  }
  return -1;
}

static inline int wire_ntp(WirePacket *p, const char *timestamp) {
  p->n = 0;
  wire_byte(p, 35);
  for (int i = 1; i < 40; i++) {
    wire_byte(p, 0);
  }
  wire_hex(p, timestamp);
  return p->n == 48 ? 48 : -1;
}

static inline int wire_stun(WirePacket *p, const char *transaction, int allocate) {
  p->n = 0;
  wire_short(p, allocate ? 3 : 1);
  wire_short(p, allocate ? 8 : 0);
  wire_hex(p, "2112a442");
  wire_hex(p, transaction);
  if (p->n != 20) {
    return -1;
  }
  if (allocate) {
    wire_hex(p, "0019000411000000");
  }
  return p->n;
}

static inline int wire_mqtt(WirePacket *p, const char *topic, const char *hex,
                            int retain) {
  int n = 0;
  while (topic[n]) {
    if (topic[n] < 32 || topic[n] > 126 || topic[n] == '#' || topic[n] == '+' ||
        n >= WIRE_LIMIT) {
      return -1;
    }
    n++;
  }
  if (!n) {
    return -1;
  }
  int count = 0;
  while (hex[count]) {
    if (count >= WIRE_LIMIT * 2) {
      return -1;
    }
    count++;
  }
  int remaining = 2 + n + count / 2;
  p->n = 0;
  wire_byte(p, retain ? 49 : 48);
  while (remaining >= 128) {
    wire_byte(p, 128 + remaining % 128);
    remaining /= 128;
  }
  wire_byte(p, remaining);
  wire_short(p, n);
  wire_text(p, topic);
  wire_hex(p, hex);
  return p->n;
}

/* Commands with untrusted single-line arguments. Reject injection and
 * overlong lines before returning any bytes to the caller. */
static inline int wire_line(WirePacket *p, const char *prefix, const char *s, int max,
                            int token) {
  p->n = 0;
  wire_text(p, prefix);
  if (!*s) {
    return -1;
  }
  while (*s) {
    if (*s < (token ? 33 : 32) || *s > 126 || p->n < 0 || p->n >= max - 2) {
      return -1;
    }
    wire_byte(p, *s++);
  }
  wire_text(p, "\r\n");
  return p->n;
}

static inline int wire_sftp(WirePacket *p, int version) {
  if (version != 3) {
    return -1;
  }
  p->n = 0;
  wire_hex(p, "000000050100000003");
  return p->n;
}
#endif
