#ifndef ZIRAN_SOCKS5_H
#define ZIRAN_SOCKS5_H
#include "ip.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* SOCKS5 messages (RFC 1928) and its password login (RFC 1929), for clients and
 * servers. These functions only read and write bytes. The caller owns sockets and time
 * limits.
 *
 * A connection carries other data right after the last message, and a server must not
 * take any of that. Readers therefore tell how many bytes a message has, as far as its
 * start shows: when that is more than `size`, read exactly the missing ones and ask
 * again. Begin with no bytes. 0 is a malformed message. */

enum { ZIRAN_SOCKS5_NO_LOGIN = 0, ZIRAN_SOCKS5_PASSWORD = 2, ZIRAN_SOCKS5_NONE = 255 };

enum { ZIRAN_SOCKS5_CONNECT = 1, ZIRAN_SOCKS5_BIND = 2, ZIRAN_SOCKS5_UDP = 3 };

enum { ZIRAN_SOCKS5_IPV4 = 1, ZIRAN_SOCKS5_NAME = 3, ZIRAN_SOCKS5_IPV6 = 4 };

/* Results in a reply. */
enum {
  ZIRAN_SOCKS5_DONE,
  ZIRAN_SOCKS5_FAILED,
  ZIRAN_SOCKS5_NOT_ALLOWED,
  ZIRAN_SOCKS5_NETWORK_UNREACHABLE,
  ZIRAN_SOCKS5_HOST_UNREACHABLE,
  ZIRAN_SOCKS5_REFUSED,
  ZIRAN_SOCKS5_EXPIRED,
  ZIRAN_SOCKS5_BAD_COMMAND,
  ZIRAN_SOCKS5_BAD_ADDRESS
};

enum {
  ZIRAN_SOCKS5_GREETING_SIZE = 2 + 255,
  ZIRAN_SOCKS5_LOGIN_SIZE = 3 + 255 + 255,
  ZIRAN_SOCKS5_MESSAGE_SIZE = 4 + 1 + 255 + 2 /* Also the start of a datagram. */
};

typedef struct {
  uint8_t type, size;
  uint8_t bytes[255]; /* An address in network order, or a name as it was sent. */
  uint16_t port;
} ZiranSocks5Address;

/* The methods that a client offers: data[1] of them, from data + 2. */
static inline size_t ziran_socks5_greeting(const uint8_t *data, size_t size) {
  if ((size > 0 && data[0] != 5) || (size > 1 && !data[1])) {
    return 0;
  }
  return size < 2 ? 2 : 2 + (size_t)data[1];
}

static inline int ziran_socks5_offers(const uint8_t *greeting, uint8_t method) {
  return memchr(greeting + 2, method, greeting[1]) != NULL;
}

/* A name of data[1] bytes from data + 2, then the size of the password and itself. */
static inline size_t ziran_socks5_login(const uint8_t *data, size_t size) {
  if ((size > 0 && data[0] != 1) || (size > 1 && !data[1])) {
    return 0;
  }
  size_t password = size < 2 ? 2 : 2 + (size_t)data[1];
  return size <= password ? password + 1 : password + 1 + data[password];
}

/* The address begins at the fourth byte of all messages that have one. */
static inline size_t ziran_socks5_address(const uint8_t *data, size_t size,
                                          ZiranSocks5Address *out) {
  size_t start = 4, length = 4;
  if (size > 3 && data[3] == ZIRAN_SOCKS5_IPV6) {
    length = 16;
  } else if (size > 3 && data[3] == ZIRAN_SOCKS5_NAME) {
    if (size < 5) {
      return 5;
    }
    start = 5;
    length = data[4];
  } else if (size > 3 && data[3] != ZIRAN_SOCKS5_IPV4) {
    return 0;
  }
  if (!length) {
    return 0;
  }
  if (size < 4) {
    return 4;
  }
  size_t end = start + length;
  if (size >= end + 2) {
    out->type = data[3];
    out->size = (uint8_t)length;
    memcpy(out->bytes, data + start, length);
    out->port = (uint16_t)(data[end] << 8 | data[end + 1]);
  }
  return end + 2;
}

/* A request or a reply. data[1] is the command or the result. */
static inline size_t ziran_socks5_message(const uint8_t *data, size_t size,
                                          ZiranSocks5Address *out) {
  if ((size > 0 && data[0] != 5) || (size > 2 && data[2])) {
    return 0;
  }
  return ziran_socks5_address(data, size, out);
}

/* A datagram as it passes between client and proxy. Returns where its contents start.
 * Datagrams come whole, so a short one is malformed. data[2] is the number of a part:
 * drop those other than 0 unless you put parts together. */
static inline size_t ziran_socks5_datagram(const uint8_t *data, size_t size,
                                           ZiranSocks5Address *out) {
  size_t start = size < 4 ? 0 : ziran_socks5_address(data, size, out);
  return start > size ? 0 : start;
}

/* Writers return the size, or 0 for an address that does not fit its type. */
static inline size_t ziran_socks5_write(uint8_t out[ZIRAN_SOCKS5_MESSAGE_SIZE],
                                        uint8_t first, uint8_t code,
                                        const ZiranSocks5Address *address) {
  size_t n = 4;
  size_t length = address->type == ZIRAN_SOCKS5_IPV4   ? 4
                  : address->type == ZIRAN_SOCKS5_IPV6 ? 16
                  : address->type == ZIRAN_SOCKS5_NAME ? address->size
                                                       : 0;
  if (!length || address->size != length) {
    return 0;
  }
  out[0] = first;
  out[1] = code;
  out[2] = 0;
  out[3] = address->type;
  if (address->type == ZIRAN_SOCKS5_NAME) {
    out[n++] = (uint8_t)length;
  }
  memcpy(out + n, address->bytes, length);
  n += length;
  out[n++] = (uint8_t)(address->port >> 8);
  out[n++] = (uint8_t)address->port;
  return n;
}

static inline size_t ziran_socks5_write_message(uint8_t out[ZIRAN_SOCKS5_MESSAGE_SIZE],
                                                uint8_t code,
                                                const ZiranSocks5Address *address) {
  return ziran_socks5_write(out, 5, code, address);
}

static inline size_t ziran_socks5_write_datagram(uint8_t out[ZIRAN_SOCKS5_MESSAGE_SIZE],
                                                 const ZiranSocks5Address *address) {
  return ziran_socks5_write(out, 0, 0, address);
}

/* Names from the network may hold any byte. Hosts as text are visible ASCII, so that
 * nothing behind a proxy reads another name than the one that was checked. */
static inline int ziran_socks5_visible(const uint8_t *text, size_t size) {
  for (size_t i = 0; i < size; i++) {
    if (text[i] <= ' ' || text[i] >= 127) {
      return 0;
    }
  }
  return size > 0;
}

/* A literal IP address becomes one, everything else is a name. */
static inline int ziran_socks5_from_host(const char *host, size_t size, uint16_t port,
                                         ZiranSocks5Address *out) {
  ZiranIp ip;
  if (size > 255 || !ziran_socks5_visible((const uint8_t *)host, size)) {
    return 0;
  }
  out->port = port;
  if (ip_parse(host, (int)size, &ip)) {
    out->type = ip.size == 4 ? ZIRAN_SOCKS5_IPV4 : ZIRAN_SOCKS5_IPV6;
    out->size = (uint8_t)ip.size;
    memcpy(out->bytes, ip.bytes, (size_t)ip.size);
  } else {
    out->type = ZIRAN_SOCKS5_NAME;
    out->size = (uint8_t)size;
    memcpy(out->bytes, host, size);
  }
  return 1;
}

static inline int ziran_socks5_to_host(const ZiranSocks5Address *address,
                                       char out[256]) {
  if (address->type == ZIRAN_SOCKS5_NAME) {
    if (!ziran_socks5_visible(address->bytes, address->size)) {
      return 0;
    }
    memcpy(out, address->bytes, address->size);
    out[address->size] = 0;
    return 1;
  }
  ZiranIp ip;
  ip.size = address->size;
  memcpy(ip.bytes, address->bytes, address->size);
  ip_format(&ip, out);
  return 1;
}
#endif
