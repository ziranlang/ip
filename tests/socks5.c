/* cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -I.. socks5.c &&
 * ./a.out */
#include <assert.h>
#include <dns-reply.h>
#include <socks5.h>
#include <stdio.h>
#include <stdlib.h>

typedef size_t Reader(const uint8_t *, size_t, ZiranSocks5Address *);

static const uint8_t *bytes(const char *text) {
  return (const uint8_t *)text;
}

static size_t greeting(const uint8_t *data, size_t size, ZiranSocks5Address *out) {
  (void)out;
  return ziran_socks5_greeting(data, size);
}

static size_t login(const uint8_t *data, size_t size, ZiranSocks5Address *out) {
  (void)out;
  return ziran_socks5_login(data, size);
}

/* Reads a message as from a socket: only the bytes that were asked for, in memory of
 * exactly their size. Returns the size of the message, 0 if malformed, or `size` + 1 if
 * the message goes on after these bytes. */
static size_t receive(Reader *read, const uint8_t *data, size_t size,
                      ZiranSocks5Address *out) {
  size_t have = 0;
  for (;;) {
    uint8_t *part = malloc(have + !have);
    assert(part);
    memcpy(part, data, have);
    size_t need = read(part, have, out);
    free(part);
    if (!need || need == have) {
      return need;
    }
    assert(need > have);
    if (need > size) {
      return size + 1;
    }
    have = need;
  }
}

static void check_messages(void) {
  ZiranSocks5Address a, b;
  uint8_t out[ZIRAN_SOCKS5_MESSAGE_SIZE + 8];
  char host[256], name[257];

  const struct {
    const char *host;
    size_t size;
    uint8_t type;
  } hosts[] = {
      {"192.0.2.7", 10, 1}, {"2001:db8::7", 22, 4}, {"a", 8, 3}, {"db.ex", 12, 3}};

  for (size_t i = 0; i < 4; i++) {
    assert(ziran_socks5_from_host(hosts[i].host, strlen(hosts[i].host), 0x1538, &a));
    size_t n = ziran_socks5_write_message(out, 1, &a);
    assert(n == hosts[i].size && out[0] == 5 && out[1] == 1 && !out[2]);
    assert(out[3] == hosts[i].type && out[n - 2] == 0x15 && out[n - 1] == 0x38);
    memset(out + n, 0xee, 8);
    assert(receive(ziran_socks5_message, out, n + 8, &b) == n);
    assert(ziran_socks5_to_host(&b, host) && !strcmp(host, hosts[i].host));
    assert(b.port == 0x1538);
    for (size_t k = 0; k < n; k++) {
      assert(receive(ziran_socks5_message, out, k, &b) == k + 1);
    }
    assert(ziran_socks5_write_datagram(out, &a) == n && !out[0] && !out[1]);
    assert(ziran_socks5_datagram(out, n + 8, &b) == n);
    assert(!ziran_socks5_datagram(out, n - 1, &b) &&
           !ziran_socks5_datagram(out, 3, &b));
  }
  /* The longest name fits, and no longer one. */
  memset(name, 'x', 257);
  assert(ziran_socks5_from_host(name, 255, 1, &a));
  assert(ziran_socks5_write_message(out, 0, &a) == ZIRAN_SOCKS5_MESSAGE_SIZE);
  assert(receive(ziran_socks5_message, out, ZIRAN_SOCKS5_MESSAGE_SIZE, &b) ==
         ZIRAN_SOCKS5_MESSAGE_SIZE);
  assert(ziran_socks5_to_host(&b, host) && strlen(host) == 255);
  assert(!ziran_socks5_from_host(name, 256, 1, &a));
  /* Another version, a used reserved byte, an unknown type and an empty name. */
  assert(!ziran_socks5_message(bytes("\4"), 1, &b));
  assert(!ziran_socks5_message(bytes("\5\1\1"), 3, &b));
  assert(!ziran_socks5_message(bytes("\5\1\0\2"), 4, &b));
  assert(!ziran_socks5_message(bytes("\5\1\0\3\0"), 5, &b));
  /* A name with an end inside is kept as sent, and is no host. */
  assert(ziran_socks5_message(bytes("\5\1\0\3\3a\0b\0\120"), 10, &b) == 10);
  assert(b.size == 3 && !ziran_socks5_to_host(&b, host));
  assert(!ziran_socks5_from_host("a\nb", 3, 1, &a));
  assert(!ziran_socks5_from_host("", 0, 1, &a));
  a.type = 2;
  assert(!ziran_socks5_write_message(out, 0, &a));
  a.type = 1;
  a.size = 5;
  assert(!ziran_socks5_write_message(out, 0, &a));
}

static void check_start(void) {
  const uint8_t offer[] = {5, 2, 2, 0, 5, 1};
  assert(receive(greeting, offer, 6, NULL) == 4);
  assert(ziran_socks5_offers(offer, 0) && ziran_socks5_offers(offer, 2));
  assert(!ziran_socks5_offers(offer, 5));
  assert(receive(greeting, offer, 3, NULL) == 4);
  assert(!ziran_socks5_greeting(bytes("\5\0"), 2));
  assert(!ziran_socks5_greeting(bytes("GE"), 2));
  const uint8_t user[] = {1, 2, 'm', 'e', 3, 'k', 'e', 'y', 5};
  assert(receive(login, user, 9, NULL) == 8);
  assert(receive(login, user, 7, NULL) == 8);
  assert(!ziran_socks5_login(bytes("\5"), 1));
  assert(!ziran_socks5_login(bytes("\1\0"), 2));
}

static size_t question(uint8_t *out, const char *labels, size_t size, uint8_t type) {
  const uint8_t header[12] = {0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1};
  const uint8_t end[4] = {0, type, 0, 1};
  memcpy(out, header, 12);
  memcpy(out + 12, labels, size);
  memcpy(out + 12 + size, end, 4);
  return 16 + size;
}

static void check_dns(void) {
  uint8_t packet[600], out[ZIRAN_DNS_REPLY_SIZE];
  ZiranDnsQuestion q;
  ZiranIp ip;
  size_t n = question(packet, "\2Db\7Example", 12, ZIRAN_DNS_A);
  assert(ziran_dns_question(packet, n + 20, &q) && q.end == n);
  assert(q.type == 1 && q.cls == 1 && !strcmp(q.name, "db.example"));
  assert(ip_parse("198.18.0.1", 10, &ip));
  size_t size = ziran_dns_reply(packet, &q, ZIRAN_DNS_OK, &ip, 60, out);
  assert(size == n + 16);
  assert(!memcmp(out, "\xab\xcd\x81\x80\0\1\0\1\0\0\0\0\2Db", 15));
  assert(!memcmp(out + n, "\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\xc6\x12\0\1", 16));
  size = ziran_dns_reply(packet, &q, ZIRAN_DNS_FAILED, NULL, 0, out);
  assert(size == n && out[3] == 0x82 && !out[7] && !out[11]);
  for (size_t i = 0; i < n; i++) {
    uint8_t *part = malloc(i + !i);
    assert(part);
    memcpy(part, packet, i);
    assert(!ziran_dns_question(part, i, &q));
    free(part);
  }
  /* Flags, counts, the size of a label and a character. */
  const size_t bad[] = {2, 4, 5, 7, 9, 12, 13};
  for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
    n = question(packet, "\2db\0", 4, 1);
    packet[bad[i]] = 0xc0;
    assert(!ziran_dns_question(packet, n, &q));
  }
  n = question(packet, "", 1, 1);
  assert(ziran_dns_question(packet, n, &q) && !q.name[0]);
  /* 253 characters are the longest name. */
  char labels[260];
  memset(labels, 'x', sizeof labels);
  labels[0] = labels[64] = labels[128] = 63;
  labels[192] = 61;
  labels[254] = 0;
  n = question(packet, labels, 255, ZIRAN_DNS_AAAA);
  assert(ziran_dns_question(packet, n, &q) && strlen(q.name) == 253);
  assert(ip_parse("fdc0:de00::1", 12, &ip));
  assert(ziran_dns_reply(packet, &q, 0, &ip, 60, out) == ZIRAN_DNS_REPLY_SIZE);
  labels[192] = 62;
  labels[254] = 'x';
  labels[255] = 0;
  n = question(packet, labels, 256, ZIRAN_DNS_AAAA);
  assert(!ziran_dns_question(packet, n, &q));
}

int main(void) {
  check_messages();
  check_start();
  check_dns();
  puts("PASS SOCKS5 messages and DNS replies");
  return 0;
}
