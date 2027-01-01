#ifndef ZIRAN_DNS_REPLY_H
#define ZIRAN_DNS_REPLY_H
#include "ip.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The server side of DNS (RFC 1035) for a program that answers a few names itself: one
 * question in, one reply out. Nothing else of the packet, such as EDNS options, is read
 * or returned. */

enum { ZIRAN_DNS_A = 1, ZIRAN_DNS_AAAA = 28, ZIRAN_DNS_IN = 1 };

enum { ZIRAN_DNS_OK = 0, ZIRAN_DNS_FAILED = 2, ZIRAN_DNS_NO_NAME = 3 };

enum { ZIRAN_DNS_REPLY_SIZE = 12 + 255 + 4 + 12 + 16 };

typedef struct {
  char name[254]; /* In lower case, without a dot at the end. Empty for the root. */
  uint16_t type, cls;
  size_t end; /* Of the question in the packet. */
} ZiranDnsQuestion;

/* Reads the question of a standard query. Labels may have letters, digits, `-` and `_`.
 * A name in a first question has nothing to refer back to, so compression is refused.
 */
static inline int ziran_dns_question(const uint8_t *packet, size_t size,
                                     ZiranDnsQuestion *out) {
  size_t at = 12, n = 0;
  /* No reply, the usual kind of query, and one question without any answers. */
  if (size < 12 || packet[2] & 0xf8 || packet[4] || packet[5] != 1 || packet[6] ||
      packet[7] || packet[8] || packet[9]) {
    return 0;
  }
  for (;;) {
    if (at >= size) {
      return 0;
    }
    size_t length = packet[at++];
    if (!length) {
      break;
    }
    if (length > 63 || length > size - at || n + (n > 0) + length > 253) {
      return 0;
    }
    if (n) {
      out->name[n++] = '.';
    }
    for (; length; length--) {
      uint8_t c = packet[at++];
      if (c >= 'A' && c <= 'Z') {
        c = (uint8_t)(c + 'a' - 'A');
      } else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
                   c == '_')) {
        return 0;
      }
      out->name[n++] = (char)c;
    }
  }
  if (size - at < 4) {
    return 0;
  }
  out->name[n] = 0;
  out->type = (uint16_t)(packet[at] << 8 | packet[at + 1]);
  out->cls = (uint16_t)(packet[at + 2] << 8 | packet[at + 3]);
  out->end = at + 4;
  return 1;
}

/* Writes the reply to that packet, with `address` as the answer unless it is NULL. Its
 * family must be the one of the question. Returns the size. */
static inline size_t ziran_dns_reply(const uint8_t *packet,
                                     const ZiranDnsQuestion *question, uint8_t code,
                                     const ZiranIp *address, uint32_t seconds,
                                     uint8_t out[ZIRAN_DNS_REPLY_SIZE]) {
  size_t n = question->end;
  memcpy(out, packet, n);
  out[2] = (uint8_t)(0x80 | (packet[2] & 1)); /* A reply, and whether recursion... */
  out[3] = (uint8_t)(0x80 | (code & 15));     /* ...was wanted and is there. */
  memset(out + 6, 0, 6);
  if (address) {
    /* The name is the one of the question, at offset 12. */
    const uint8_t record[12] = {0xc0,
                                12,
                                (uint8_t)(question->type >> 8),
                                (uint8_t)question->type,
                                (uint8_t)(question->cls >> 8),
                                (uint8_t)question->cls,
                                (uint8_t)(seconds >> 24),
                                (uint8_t)(seconds >> 16),
                                (uint8_t)(seconds >> 8),
                                (uint8_t)seconds,
                                0,
                                (uint8_t)address->size};
    out[7] = 1;
    memcpy(out + n, record, sizeof record);
    memcpy(out + n + sizeof record, address->bytes, (size_t)address->size);
    n += sizeof record + (size_t)address->size;
  }
  return n;
}
#endif
