// Device EAT, claim set v1 (firmware/protocol/eat-claims.md): payload, protected header, Sig_structure, COSE_Sign1.
// Pure functions, no Arduino dependency. Every builder returns the bytes written, or 0 if the buffer is too small.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define EAT_PROFILE "urn:uuid:fbbe8e5a-0a1d-4e19-a603-1f8706db4da1"
#define EAT_SWNAME "trace_signer"
#define EAT_SWVERSION "3"
#define EAT_MAX_SESSION 48
#define EAT_MAX_COSE 340

struct EatBuf {
  uint8_t* p;
  size_t cap;
  size_t n;
  bool over;
};

static inline void eatPut(EatBuf& b, uint8_t v) {
  if (b.n < b.cap) b.p[b.n++] = v;
  else b.over = true;
}
static inline void eatPutN(EatBuf& b, const uint8_t* d, size_t len) {
  for (size_t i = 0; i < len; i++) eatPut(b, d[i]);
}
// CBOR head, shortest form (RFC 8949 section 3).
static inline void eatHead(EatBuf& b, uint8_t major, uint32_t v) {
  uint8_t m = (uint8_t)(major << 5);
  if (v < 24) {
    eatPut(b, m | (uint8_t)v);
  } else if (v < 256) {
    eatPut(b, m | 24); eatPut(b, (uint8_t)v);
  } else if (v < 65536) {
    eatPut(b, m | 25); eatPut(b, (uint8_t)(v >> 8)); eatPut(b, (uint8_t)v);
  } else {
    eatPut(b, m | 26); eatPut(b, (uint8_t)(v >> 24)); eatPut(b, (uint8_t)(v >> 16));
    eatPut(b, (uint8_t)(v >> 8)); eatPut(b, (uint8_t)v);
  }
}
static inline void eatBstr(EatBuf& b, const uint8_t* d, size_t len) { eatHead(b, 2, (uint32_t)len); eatPutN(b, d, len); }
static inline void eatTstr(EatBuf& b, const char* s) {
  size_t len = strlen(s);
  eatHead(b, 3, (uint32_t)len);
  eatPutN(b, (const uint8_t*)s, len);
}

// The 8-claim map, keys in ascending order of their encoded bytes: 10, 265, 270, 271,
// -70001 .. -70004. A CBOR negative integer -1-n is major type 1 with argument n.
static inline size_t eatBuildPayload(uint8_t* out, size_t cap, const uint8_t nonce[32], const char* session,
                                     uint32_t epoch, const uint8_t digest[32], const uint8_t serial[9]) {
  EatBuf b = {out, cap, 0, false};
  eatPut(b, 0xA8);
  eatHead(b, 0, 10);     eatBstr(b, nonce, 32);
  eatHead(b, 0, 265);    eatTstr(b, EAT_PROFILE);
  eatHead(b, 0, 270);    eatTstr(b, EAT_SWNAME);
  eatHead(b, 0, 271);    eatHead(b, 4, 1); eatTstr(b, EAT_SWVERSION);
  eatHead(b, 1, 70000);  eatTstr(b, session);
  eatHead(b, 1, 70001);  eatHead(b, 0, epoch);
  eatHead(b, 1, 70002);  eatBstr(b, digest, 32);
  eatHead(b, 1, 70003);  eatBstr(b, serial, 9);
  return b.over ? 0 : b.n;
}

// { 1: -7, 4: h'<kid>' } : alg ES256, kid = SHA-256 of the 64-byte X||Y public key.
static inline size_t eatBuildProtected(uint8_t* out, size_t cap, const uint8_t kid[32]) {
  EatBuf b = {out, cap, 0, false};
  eatPut(b, 0xA2);
  eatHead(b, 0, 1); eatHead(b, 1, 6);
  eatHead(b, 0, 4); eatBstr(b, kid, 32);
  return b.over ? 0 : b.n;
}

// ["Signature1", protected, h'', payload]: the bytes whose SHA-256 the chip signs.
static inline size_t eatBuildSigStructure(uint8_t* out, size_t cap, const uint8_t* prot, size_t protLen,
                                          const uint8_t* payload, size_t payloadLen) {
  EatBuf b = {out, cap, 0, false};
  eatPut(b, 0x84);
  eatTstr(b, "Signature1");
  eatBstr(b, prot, protLen);
  eatBstr(b, nullptr, 0);
  eatBstr(b, payload, payloadLen);
  return b.over ? 0 : b.n;
}

// Untagged COSE_Sign1: [protected, {}, payload, signature].
static inline size_t eatBuildCose(uint8_t* out, size_t cap, const uint8_t* prot, size_t protLen,
                                  const uint8_t* payload, size_t payloadLen, const uint8_t sig[64]) {
  EatBuf b = {out, cap, 0, false};
  eatPut(b, 0x84);
  eatBstr(b, prot, protLen);
  eatPut(b, 0xA0);
  eatBstr(b, payload, payloadLen);
  eatBstr(b, sig, 64);
  return b.over ? 0 : b.n;
}
