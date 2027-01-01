#include "socks5.h"
#include <math.h>
#include <stdlib.h>
#include <ziran_value.h>

static _Noreturn void fail(const char *message) {
  zxv_throw(zxv_concat(zxv_string("SOCKS5: "), zxv_string(message)));
  abort();
}

static unsigned number(zx_value value, unsigned most, const char *message) {
  double number = zxv_is_number(value) ? zxv_as_number(value) : -1;
  if (!(number >= 0 && number <= most && number == floor(number))) {
    fail(message);
  }
  return (unsigned)number;
}

static uint8_t at(zx_value bytes, size_t i) {
  return (uint8_t)number(zxv_get(bytes, zxv_number((double)i)), 255,
                         "a byte is a number up to 255");
}

static zx_value new_bytes(const uint8_t *data, size_t size) {
  zx_value out = zxv_new_bytes(zxv_number((double)size));
  for (size_t i = 0; i < size; i++) {
    zxv_set(out, zxv_number((double)i), zxv_number(data[i]));
  }
  return out;
}

/* Of an array or of bytes. */
static double length_of(zx_value list) {
  return zxv_is_string(list) ? -1 : zxv_length(list);
}

/* Copies the start of a message and returns its size. */
static size_t start_of(zx_value bytes, uint8_t *out, size_t most) {
  double length = length_of(bytes);
  if (!(length >= 0)) {
    fail("a message is a Uint8Array");
  }
  size_t size = length < (double)most ? (size_t)length : most;
  for (size_t i = 0; i < size; i++) {
    out[i] = at(bytes, i);
  }
  return size;
}

/* Visible characters, and for a login also spaces. */
static size_t text(zx_value value, char out[255], int spaces, const char *message) {
  double length = zxv_is_string(value) ? zxv_length(value) : 0;
  if (length < 1 || length > 255) {
    fail(message);
  }
  for (size_t i = 0; i < (size_t)length; i++) {
    int c = zxv_char_code(value, (int)i);
    if (c > 126 || c < (spaces ? ' ' : '!')) {
      fail(message);
    }
    out[i] = (char)c;
  }
  return (size_t)length;
}

static ZiranSocks5Address address(zx_value host, zx_value port) {
  static const char message[] = "a host is an IP address or an ASCII name";
  ZiranSocks5Address out;
  char name[255];
  size_t size = text(host, name, 0, message);
  uint16_t place = (uint16_t)number(port, 65535, "a port is a number up to 65535");
  if (!ziran_socks5_from_host(name, size, place, &out)) {
    fail(message);
  }
  return out;
}

static zx_value host_of(const ZiranSocks5Address *from) {
  char host[256];
  if (!ziran_socks5_to_host(from, host)) {
    fail("the host has characters that no name has");
  }
  return zxv_string(host);
}

static zx_value greeting(zx_value methods) {
  uint8_t out[ZIRAN_SOCKS5_GREETING_SIZE] = {5};
  double count = length_of(methods);
  if (!(count >= 1 && count <= 255)) {
    fail("a greeting offers 1 to 255 methods");
  }
  out[1] = (uint8_t)count;
  for (size_t i = 0; i < out[1]; i++) {
    out[2 + i] = (uint8_t)number(zxv_get(methods, zxv_number((double)i)), 255,
                                 "a method is a number up to 255");
  }
  return new_bytes(out, 2 + (size_t)out[1]);
}

static zx_value read_greeting(zx_value bytes) {
  uint8_t data[ZIRAN_SOCKS5_GREETING_SIZE];
  size_t size = start_of(bytes, data, sizeof data);
  size_t need = ziran_socks5_greeting(data, size);
  if (!need) {
    fail("malformed greeting");
  }
  return need > size ? zxv_null() : new_bytes(data + 2, need - 2);
}

static zx_value login(zx_value name, zx_value password) {
  static const char message[] = "a login has 1 to 255 ASCII characters";
  uint8_t out[ZIRAN_SOCKS5_LOGIN_SIZE] = {1};
  size_t size = text(name, (char *)out + 2, 1, message);
  size_t more = text(password, (char *)out + 3 + size, 1, message);
  out[1] = (uint8_t)size;
  out[2 + size] = (uint8_t)more;
  return new_bytes(out, 3 + size + more);
}

static zx_value message(zx_value code, zx_value host, zx_value port) {
  uint8_t out[ZIRAN_SOCKS5_MESSAGE_SIZE];
  ZiranSocks5Address to = address(host, port);
  uint8_t byte = (uint8_t)number(code, 255, "a code is a number up to 255");
  return new_bytes(out, ziran_socks5_write_message(out, byte, &to));
}

static zx_value read_message(zx_value bytes) {
  uint8_t data[ZIRAN_SOCKS5_MESSAGE_SIZE];
  ZiranSocks5Address from;
  size_t size = start_of(bytes, data, sizeof data);
  size_t need = ziran_socks5_message(data, size, &from);
  if (!need) {
    fail("malformed message");
  }
  if (need > size) {
    return zxv_null();
  }
  zx_value out = zxv_object();
  zxv_set(out, zxv_string("code"), zxv_number(data[1]));
  zxv_set(out, zxv_string("host"), host_of(&from));
  zxv_set(out, zxv_string("port"), zxv_number(from.port));
  zxv_set(out, zxv_string("size"), zxv_number((double)need));
  return out;
}

static zx_value datagram(zx_value host, zx_value port, zx_value contents) {
  uint8_t start[ZIRAN_SOCKS5_MESSAGE_SIZE];
  ZiranSocks5Address to = address(host, port);
  size_t n = ziran_socks5_write_datagram(start, &to);
  double length = length_of(contents);
  if (!(length >= 0 && length <= 65535)) {
    fail("the contents are a Uint8Array of at most 65535 bytes");
  }
  size_t size = (size_t)length;
  zx_value out = zxv_new_bytes(zxv_number((double)(n + size)));
  for (size_t i = 0; i < n + size; i++) {
    zxv_set(out, zxv_number((double)i),
            zxv_number(i < n ? start[i] : at(contents, i - n)));
  }
  return out;
}

static zx_value read_datagram(zx_value bytes) {
  uint8_t data[ZIRAN_SOCKS5_MESSAGE_SIZE];
  ZiranSocks5Address from;
  size_t size = start_of(bytes, data, sizeof data);
  size_t start = ziran_socks5_datagram(data, size, &from);
  if (!start || data[2]) {
    fail(start ? "a part of a datagram" : "malformed datagram");
  }
  zx_value out = zxv_object();
  zxv_set(out, zxv_string("host"), host_of(&from));
  zxv_set(out, zxv_string("port"), zxv_number(from.port));
  zxv_set(out, zxv_string("start"), zxv_number((double)start));
  return out;
}

static void zx_module_init(void) {
  zxv_type_source(
      "export interface Message { code: number; host: string; port: number; size: "
      "number; }\n"
      "export interface Datagram { host: string; port: number; start: number; }\n"
      "export declare const greeting: (methods: number[]) => Uint8Array;\n"
      "export declare const readGreeting: (bytes: Uint8Array) => Uint8Array | null;\n"
      "export declare const login: (name: string, password: string) => Uint8Array;\n"
      "export declare const message: (code: number, host: string, port: number) => "
      "Uint8Array;\n"
      "export declare const readMessage: (bytes: Uint8Array) => Message | null;\n"
      "export declare const datagram: (host: string, port: number, contents: "
      "Uint8Array) => Uint8Array;\n"
      "export declare const readDatagram: (bytes: Uint8Array) => Datagram;\n");
  zxv_export("greeting", zxv_callback(greeting));
  zxv_export("readGreeting", zxv_callback(read_greeting));
  zxv_export("login", zxv_callback(login));
  zxv_export("message", zxv_callback(message));
  zxv_export("readMessage", zxv_callback(read_message));
  zxv_export("datagram", zxv_callback(datagram));
  zxv_export("readDatagram", zxv_callback(read_datagram));
}
