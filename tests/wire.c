#include "../wire.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void check_dns(void) {
  WirePacket p;
  char name[256], param[360];
  assert(wire_dns(&p, "example.com.", 1, 0, 0) == 29);
  assert(wire_doh(&p, param, sizeof(param)) == 39 &&
         !strcmp(param, "AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"));
  assert(wire_doh(&p, param, 39) < 0);
  assert(wire_dns(&p, ".", 2, 65535, 0) == 17);
  assert(wire_dns(&p, "bad..local", 1, 0, 0) < 0);
  assert(wire_dns(&p, "bad.local", 1, 65536, 0) < 0);
  assert(wire_dns(&p, "_http._tcp.local", 12, 123, 1) > 0 && wire_u16(p.data) == 0 &&
         wire_u16(p.data + 2) == 0);
  char max[256];
  memset(max, 'x', 255);
  max[63] = max[127] = max[191] = '.';
  max[253] = 0;
  assert(wire_dns(&p, max, 28, 1, 0) == 271);
  max[253] = 'x';
  max[254] = 0;
  assert(wire_dns(&p, max, 28, 1, 0) < 0);
  max[63] = 'x';
  assert(wire_dns(&p, max, 28, 1, 0) < 0);
  p.n = 0;
  wire_hex(&p, "123481800001000300000000076578616d706c6503636f6d0000010001c00c000100010"
               "000003c0004c0000201c00c001c00010000003c001020010db800000000000000000000"
               "0001c00c000500010000003c000603777777c00c");
  assert(wire_answer(&p, 4660, 0, name) == 1 && !strcmp(name, "192.0.2.1"));
  assert(wire_answer(&p, 4660, 1, name) == 28 && !strcmp(name, "2001:db8::1"));
  assert(wire_answer(&p, 4660, 2, name) == 5 && !strcmp(name, "www.example.com"));
  assert(wire_answer(&p, 1, 0, name) < 0 && wire_answer(&p, 4660, 3, name) < 0);
  int len = p.n;
  for (int n = 0; n < len; n++) {
    p.n = n;
    assert(wire_answer(&p, 4660, 2, name) < 0);
  }
  p.n = len;
  p.data[2] |= 2;
  assert(wire_answer(&p, 4660, 0, name) < 0);
  p.data[2] = 129;
  p.data[30] = 29;
  assert(wire_answer(&p, 4660, 0, name) < 0);
  p.n = 0;
  wire_hex(&p, "000084000000000100000000055f68747470045f746370056c6f63616c00000c0001000"
               "000780008055072696e74c00c");
  assert(wire_answer(&p, 0, 0, name) == 12 && !strcmp(name, "Print._http._tcp.local"));
  puts("PASS DNS A AAAA CNAME bounds compression and mDNS PTR");
}

int main(void) {
  check_dns();
  WirePacket p;
  assert(wire_ntp(&p, "0102030405060708") == 48 && p.data[0] == 35 && p.data[47] == 8);
  assert(wire_ntp(&p, "01") < 0);
  assert(wire_stun(&p, "00112233445566778899aabb", 0) == 20 && wire_u16(p.data) == 1);
  assert(wire_stun(&p, "00112233445566778899aabb", 1) == 28 &&
         wire_u16(p.data + 20) == 25 && p.data[24] == 17);
  assert(wire_stun(&p, "deadbeef", 1) < 0);
  assert(wire_mqtt(&p, "ziran/data", "00ff", 1) == 16 && p.data[0] == 49);
  char topic[1501];
  memset(topic, 'a', 1500);
  topic[126] = 0;
  assert(wire_mqtt(&p, topic, "", 0) == 131 && p.data[1] == 128 && p.data[2] == 1);
  topic[126] = 'a';
  topic[1500] = 0;
  assert(wire_mqtt(&p, topic, "", 0) < 0);
  assert(wire_mqtt(&p, "+", "", 1) < 0 && wire_mqtt(&p, "t", "a", 1) < 0 &&
         wire_mqtt(&p, "t", "gg", 0) < 0);
  assert(wire_line(&p, "EHLO ", "example.com\r\nQUIT", 512, 1) < 0);
  assert(wire_line(&p, "USER ", "name", 11, 1) == 11 &&
         wire_line(&p, "USER ", "name", 10, 1) < 0);
  assert(wire_sftp(&p, 3) == 9 && wire_sftp(&p, 4) < 0);
  puts("PASS NTP STUN TURN MQTT mail and SFTP framing");
  return 0;
}
