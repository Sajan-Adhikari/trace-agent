#include <ArduinoECCX08.h>
#include "chip.h"

namespace {
const int SLOT_TRACE = 2;  // P-256, ExtSig: the record key
const int SLOT_EAT = 0;    // P-256, ExtSig: the EAT key

ECCX08Class signer(Wire, 0x36);  // TrustFLEX; the library's own ECCX08 object is at 0x60
bool started = false;

// Starts the library on first use, so a chip missing at boot is picked up later.
bool ready() { return started || chip::begin(); }
}  // namespace

bool chip::begin() {
  started = signer.begin() == 1;
  return started;
}

bool chip::serial(uint8_t sn[9]) {
  uint8_t buf[12];  // the library wants 12 bytes; the serial number is the first 9
  if (!ready() || signer.serialNumber(buf, sizeof(buf)) != 1) return false;
  if (buf[0] != 0x01 || buf[1] != 0x23) return false;  // every ATECC608 serial starts 01 23
  memcpy(sn, buf, 9);
  return true;
}

bool chip::publicKeyTrace(uint8_t pub[64]) {
  return ready() && signer.generatePublicKey(SLOT_TRACE, pub) == 1;
}

bool chip::publicKeyEat(uint8_t pub[64]) {
  return ready() && signer.generatePublicKey(SLOT_EAT, pub) == 1;
}

bool chip::signTrace(const uint8_t digest[32], uint8_t sig[64]) {
  return ready() && signer.ecSign(SLOT_TRACE, digest, sig) == 1;
}

bool chip::signEat(const uint8_t digest[32], uint8_t sig[64]) {
  return ready() && signer.ecSign(SLOT_EAT, digest, sig) == 1;
}
