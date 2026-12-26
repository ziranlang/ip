#ifndef ZIRAN_IP_H
#define ZIRAN_IP_H

/* Strict address literals. No DNS, zone identifiers or URI delimiters. */
typedef struct {
  unsigned char bytes[16];
  int size;
} ZiranIp;

static inline int ip_decimal(const char *s, int n, int max) {
  if (n < 1 || n > 3 || (n > 1 && *s == '0')) {
    return -1;
  }
  int value = 0;
  for (int i = 0; i < n; i++) {
    if (s[i] < '0' || s[i] > '9') {
      return -1;
    }
    value = value * 10 + s[i] - '0';
  }
  return value <= max ? value : -1;
}

static inline int ip_v4(const char *s, int n, unsigned char *out) {
  int pos = 0;
  for (int i = 0; i < 4; i++) {
    int start = pos;
    while (pos < n && s[pos] != '.') {
      pos++;
    }
    int byte = ip_decimal(s + start, pos - start, 255);
    if (byte < 0 || (pos == n) != (i == 3)) {
      return 0;
    }
    out[i] = (unsigned char)byte;
    pos++;
  }
  return 1;
}

static inline int ip_parse(const char *s, int n, ZiranIp *ip) {
  if (n < 2 || n > 45) {
    return 0;
  }
  if (ip_v4(s, n, ip->bytes)) {
    ip->size = 4;
    return 1;
  }
  int pos = 0, used = 0, gap = -1;
  if (s[0] == ':' && s[1] == ':') {
    gap = 0;
    pos = 2;
  }
  while (pos < n) {
    if (used >= 16) {
      return 0;
    }
    int start = pos, value = 0;
    while (pos < n && s[pos] != ':' && s[pos] != '.') {
      int c = s[pos++];
      if (c >= 'A' && c <= 'F') {
        c += 'a' - 'A';
      }
      int digit = c >= '0' && c <= '9'   ? c - '0'
                  : c >= 'a' && c <= 'f' ? c - 'a' + 10
                                         : -1;
      if (digit < 0 || pos - start > 4) {
        return 0;
      }
      value = value * 16 + digit;
    }
    if (pos == start) {
      return 0;
    }
    if (pos < n && s[pos] == '.') {
      if (used > 12 || !ip_v4(s + start, n - start, ip->bytes + used)) {
        return 0;
      }
      used += 4;
      break;
    }
    ip->bytes[used++] = (unsigned char)(value >> 8);
    ip->bytes[used++] = (unsigned char)value;
    if (pos == n) {
      break;
    }
    if (++pos == n) {
      return 0;
    }
    if (s[pos] == ':') {
      if (gap >= 0) {
        return 0;
      }
      gap = used;
      pos++;
    }
  }
  if (gap >= 0) {
    if (used == 16) {
      return 0;
    }
    for (int i = used - 1; i >= gap; i--) {
      ip->bytes[i + 16 - used] = ip->bytes[i];
    }
    for (int i = gap; i < gap + 16 - used; i++) {
      ip->bytes[i] = 0;
    }
  } else if (used != 16) {
    return 0;
  }
  ip->size = 16;
  return 1;
}

static inline int ip_digits(char *out, int value, int base) {
  int n = 0;
  do {
    out[n++] = "0123456789abcdef"[value % base];
    value /= base;
  } while (value);
  for (int i = 0; i < n / 2; i++) {
    char t = out[i];
    out[i] = out[n - i - 1];
    out[n - i - 1] = t;
  }
  return n;
}

static inline void ip_format(const ZiranIp *ip, char out[46]) {
  int n = 0;
  const unsigned char *b = ip->bytes;
  if (ip->size == 16) {
    int best = -1, length = 1, run = 0;
    for (int i = 0; i < 8; i++) {
      run = b[2 * i] || b[2 * i + 1] ? 0 : run + 1;
      if (run > length) {
        best = i + 1 - run;
        length = run;
      }
    }
    int mapped = best == 0 && length == 5 && b[10] == 255 && b[11] == 255;
    for (int i = 0; i < (mapped ? 6 : 8);) {
      if (i == best) {
        out[n++] = ':';
        out[n++] = ':';
        i += length;
        continue;
      }
      if (n && out[n - 1] != ':') {
        out[n++] = ':';
      }
      n += ip_digits(out + n, b[i * 2] * 256 + b[i * 2 + 1], 16);
      i++;
    }
    if (!mapped) {
      out[n] = 0;
      return;
    }
    out[n++] = ':';
    b += 12;
  }
  for (int i = 0; i < 4; i++) {
    if (i) {
      out[n++] = '.';
    }
    n += ip_digits(out + n, b[i], 10);
  }
  out[n] = 0;
}

static inline int ip_network(const char *s, int n, ZiranIp *ip) {
  int slash = 0;
  while (slash < n && s[slash] != '/') {
    slash++;
  }
  if (slash == n || !ip_parse(s, slash, ip)) {
    return -1;
  }
  int bits = ip_decimal(s + slash + 1, n - slash - 1, ip->size * 8);
  if (bits < 0) {
    return -1;
  }
  for (int i = bits; i < ip->size * 8; i++) {
    ip->bytes[i / 8] &= ~(128 >> (i % 8));
  }
  return bits;
}
#endif
