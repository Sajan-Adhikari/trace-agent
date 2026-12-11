// Read-only identity dump of 0x35/0x36/0x38, one line per item for scripts/decode_ecc608.py.
// sendCommand() refuses every opcode/mode outside kAllowed: no Write, Lock or private-key GenKey.

#include <Wire.h>

const uint8_t kAddrs[] = {0x35, 0x36, 0x38};

const uint8_t OP_READ = 0x02;
const uint8_t OP_RANDOM = 0x1B;
const uint8_t OP_INFO = 0x30;
const uint8_t OP_GENKEY = 0x40;
const uint8_t OP_SELFTEST = 0x77;

const uint8_t ZONE_CONFIG = 0x00;
const uint8_t ZONE_32_BYTES = 0x80;
const uint8_t GENKEY_MODE_PUBLIC = 0x00;
const uint8_t SELFTEST_MODE_ALL = 0x3B;
const uint8_t RANDOM_SEED_UPDATE = 0x00;

// Worst-case execution times in ms, ATECC608 at its slowest clock divider
// (CryptoAuthLib device_execution_time_608_m2). We poll, so this is a timeout.
const uint16_t T_INFO = 5, T_READ = 5, T_RANDOM = 23, T_GENKEY = 653, T_SELFTEST = 2324;

bool allowed(uint8_t op, uint8_t p1) {
  switch (op) {
    case OP_INFO: return p1 == 0x00;                      // revision only
    case OP_READ: return (p1 & 0x7F) == ZONE_CONFIG;      // config zone only
    case OP_RANDOM: return p1 == RANDOM_SEED_UPDATE;
    case OP_GENKEY: return p1 == GENKEY_MODE_PUBLIC;      // never 0x04 (new private key)
    case OP_SELFTEST: return p1 == SELFTEST_MODE_ALL;
    default: return false;
  }
}

uint16_t crc16(const uint8_t* data, size_t len) {
  uint16_t crc = 0;
  for (size_t i = 0; i < len; i++) {
    for (uint8_t shift = 0x01; shift > 0x00; shift <<= 1) {
      uint8_t dataBit = (data[i] & shift) ? 1 : 0;
      uint8_t crcBit = crc >> 15;
      crc <<= 1;
      if (dataBit != crcBit) crc ^= 0x8005;
    }
  }
  return crc;
}

// SDA held low for >60 us (address 0x00 at 100 kHz), then >1.5 ms (tWHI).
void wakeAll() {
  Wire.beginTransmission(0x00);
  Wire.endTransmission();
  delay(3);
}

void wordAddress(uint8_t addr, uint8_t word) {
  Wire.beginTransmission(addr);
  Wire.write(word);
  Wire.endTransmission();
}
void idleDevice(uint8_t addr) { wordAddress(addr, 0x02); }
void sleepDevice(uint8_t addr) { wordAddress(addr, 0x01); }

// Reads the wake response (0x04, 0x11). The wake pulse wakes every device on the bus; the others
// are put back to sleep, or their watchdog runs out while we talk to this one.
bool wake(uint8_t addr) {
  wakeAll();
  for (uint8_t other : kAddrs) {
    if (other != addr) sleepDevice(other);
  }
  uint8_t buf[4];
  if (Wire.requestFrom(addr, (uint8_t)4) != 4) return false;
  for (int i = 0; i < 4; i++) buf[i] = Wire.read();
  return buf[0] == 0x04 && buf[1] == 0x11 && crc16(buf, 2) == (buf[2] | (buf[3] << 8));
}

bool sendCommand(uint8_t addr, uint8_t op, uint8_t p1, uint16_t p2) {
  if (!allowed(op, p1)) {
    Serial.print("REFUSED op=");
    Serial.print(op, HEX);
    Serial.print(" p1=");
    Serial.println(p1, HEX);
    return false;
  }
  uint8_t pkt[8];
  pkt[0] = 0x03;  // word address: command
  pkt[1] = 7;     // count: itself + opcode + p1 + p2(2) + crc(2)
  pkt[2] = op;
  pkt[3] = p1;
  pkt[4] = p2 & 0xFF;
  pkt[5] = p2 >> 8;
  uint16_t crc = crc16(&pkt[1], 5);
  pkt[6] = crc & 0xFF;
  pkt[7] = crc >> 8;
  Wire.beginTransmission(addr);
  Wire.write(pkt, sizeof(pkt));
  return Wire.endTransmission() == 0;
}

// Returns the data byte count (>0), -status for a 1-byte status packet, or -0x100 on a framing/CRC/timeout
// error. The device NACKs while busy, so poll for the length byte, then read the rest.
int receive(uint8_t addr, uint8_t* out, size_t maxData, uint16_t timeoutMs) {
  uint8_t buf[3 + 64];
  unsigned long start = millis();
  while (Wire.requestFrom(addr, (uint8_t)1) != 1) {
    if (millis() - start > timeoutMs + 50UL) return -0x100;
    delay(1);
  }
  buf[0] = Wire.read();
  uint8_t count = buf[0];
  if (count < 4 || count > 3 + maxData) return -0x100;
  if (Wire.requestFrom(addr, (uint8_t)(count - 1)) != count - 1) return -0x100;
  for (uint8_t i = 1; i < count; i++) buf[i] = Wire.read();
  if (crc16(buf, count - 2) != (buf[count - 2] | (buf[count - 1] << 8))) return -0x100;
  int n = count - 3;
  if (n == 1 && maxData > 1) return -(int)buf[1];
  memcpy(out, &buf[1], n);
  return n;
}

// One command per wake, then idle, so the ~1.3 s watchdog never expires mid-run.
int execute(uint8_t addr, uint8_t op, uint8_t p1, uint16_t p2, uint8_t* out, size_t n, uint16_t t) {
  if (!wake(addr)) return -0x101;
  int r = sendCommand(addr, op, p1, p2) ? receive(addr, out, n, t) : -0x102;
  idleDevice(addr);
  return r;
}

void printHex(const uint8_t* b, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (b[i] < 0x10) Serial.print('0');
    Serial.print(b[i], HEX);
  }
}

void printLine(uint8_t addr, const char* what, int r, const uint8_t* data) {
  Serial.print("DEV ");
  Serial.print(addr, HEX);
  Serial.print(' ');
  Serial.print(what);
  Serial.print(' ');
  if (r > 0) {
    printHex(data, r);
  } else {
    Serial.print("ERR ");
    Serial.print(-r, HEX);
  }
  Serial.println();
}

void dumpDevice(uint8_t addr) {
  uint8_t buf[64];

  int r = execute(addr, OP_INFO, 0x00, 0x0000, buf, 4, T_INFO);
  printLine(addr, "INFO", r, buf);

  uint8_t config[128];
  bool configOk = true;
  for (int block = 0; block < 4; block++) {
    // Param2 for a 32-byte config read: block number in bits 3..4 (word address = block*8).
    r = execute(addr, OP_READ, ZONE_CONFIG | ZONE_32_BYTES, block << 3, &config[block * 32], 32, T_READ);
    if (r != 32) {
      printLine(addr, "CONFIG", r, buf);
      configOk = false;
      break;
    }
  }
  if (configOk) printLine(addr, "CONFIG", 128, config);

  r = execute(addr, OP_RANDOM, RANDOM_SEED_UPDATE, 0x0000, buf, 32, T_RANDOM);
  printLine(addr, "RANDOM1", r, buf);
  r = execute(addr, OP_RANDOM, RANDOM_SEED_UPDATE, 0x0000, buf, 32, T_RANDOM);
  printLine(addr, "RANDOM2", r, buf);

  // A 1-byte response is the result bitmap (0x00 = all requested tests passed).
  r = execute(addr, OP_SELFTEST, SELFTEST_MODE_ALL, 0x0000, buf, 1, T_SELFTEST);
  printLine(addr, "SELFTEST", r, buf);

  if (!configOk) return;
  for (int slot = 0; slot < 16; slot++) {
    uint16_t keyConfig = config[96 + slot * 2] | (config[97 + slot * 2] << 8);
    if (!(keyConfig & 0x01)) continue;  // KeyConfig.Private
    r = execute(addr, OP_GENKEY, GENKEY_MODE_PUBLIC, slot, buf, 64, T_GENKEY);
    char label[16];
    snprintf(label, sizeof(label), "PUBKEY%d", slot);
    printLine(addr, label, r, buf);
  }
  sleepDevice(addr);
}

void runAll() {
  static int run = 0;
  Serial.print("BEGIN run=");
  Serial.print(++run);
  Serial.print(" uptime_ms=");
  Serial.println(millis());
  for (uint8_t addr : kAddrs) dumpDevice(addr);
  Serial.println("END");
}

void setup() {
  Serial.begin(115200);
  while (!Serial && millis() < 3000) {
  }
  Wire.begin();
  Wire.setClock(100000);
  runAll();
}

void loop() {
  if (Serial.available() && Serial.read() == 'r') runAll();
}
