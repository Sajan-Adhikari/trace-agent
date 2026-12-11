// The only door to the ECC608: one function per chip operation, the slot fixed inside each.
// No function for key generation, writes, locks, counters or HMAC. Each returns false on any chip failure.
#pragma once
#include <stdint.h>

namespace chip {
bool begin();
bool serial(uint8_t sn[9]);
bool publicKeyTrace(uint8_t pub[64]);                       // slot 2 public key, X||Y
bool publicKeyEat(uint8_t pub[64]);                         // slot 0 public key, X||Y
bool signTrace(const uint8_t digest[32], uint8_t sig[64]);  // slot 2 signature, r||s
bool signEat(const uint8_t digest[32], uint8_t sig[64]);    // slot 0 signature, r||s
}  // namespace chip
