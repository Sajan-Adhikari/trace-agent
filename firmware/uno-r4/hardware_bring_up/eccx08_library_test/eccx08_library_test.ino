// Read-only test of ArduinoECCX08 1.4.1 on the UNO R4 WiFi, TrustFLEX at 0x36: public reads and ecSign on slot 2.
// Never generatePrivateKey, writeSlot, writeConfiguration, lock, incrementCounter or HMAC.

#include <Wire.h>
#include <ArduinoECCX08.h>

ECCX08Class signer(Wire, 0x36);  // the library's own ECCX08 object talks to 0x60

// SHA-256("eccx08 library test")
const byte DIGEST[32] = {
  0xc9, 0xc6, 0x79, 0x20, 0x76, 0x08, 0xcf, 0x20, 0x63, 0x17, 0xf8, 0x53, 0xf4, 0x73, 0xb1, 0x9d,
  0xc9, 0x5f, 0x30, 0x54, 0x58, 0x43, 0xf8, 0x5a, 0x3d, 0xf6, 0xae, 0x73, 0x35, 0x42, 0xa2, 0x43,
};

void printHex(const byte* b, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (b[i] < 0x10) Serial.print('0');
    Serial.print(b[i], HEX);
  }
}

void line(const char* label, bool ok, const byte* b, size_t n) {
  Serial.print(label);
  Serial.print(ok ? " OK " : " FAIL ");
  if (ok && b) printHex(b, n);
  Serial.println();
}

// Opening the port may not reset the board, so the test runs on each line the host sends.
void runTest() {
  Serial.println("BEGIN eccx08_library_test ArduinoECCX08 1.4.1 addr 0x36");
  bool ok = signer.begin();
  line("INIT", ok, nullptr, 0);
  if (!ok) {
    Serial.println("DONE");
    return;
  }

  byte sn[12];  // the library wants 12 bytes; the serial number is the first 9
  line("SERIAL", signer.serialNumber(sn, sizeof(sn)), sn, 9);

  Serial.print("LOCKED ");
  Serial.println(signer.locked());

  byte rnd[32];
  line("RANDOM 1", signer.random(rnd, sizeof(rnd)), rnd, sizeof(rnd));
  line("RANDOM 2", signer.random(rnd, sizeof(rnd)), rnd, sizeof(rnd));

  byte pub[64];
  line("PUBKEY 2", signer.generatePublicKey(2, pub), pub, sizeof(pub));

  line("DIGEST", true, DIGEST, sizeof(DIGEST));
  for (int i = 1; i <= 5; i++) {
    byte sig[64];
    char label[8];
    snprintf(label, sizeof(label), "SIG %d", i);
    line(label, signer.ecSign(2, DIGEST, sig), sig, sizeof(sig));
  }

  Serial.println("DONE");
}

void setup() {
  Serial.begin(115200);
}

void loop() {
  if (Serial.available() && Serial.read() == '\n') runTest();
}
