// AI-assisted: written with Claude Code (Final Report, Appendix I, Table I.1 row 11).
// Signing broker for the MIKROE ECC608 Trust Click: one request and one reply per line over USB serial.
// Protocol: firmware/protocol/README.md. EAT bytes: firmware/protocol/eat-claims.md.

#include "chip.h"
#include "eat_cose.h"
#include "sha256.h"

const size_t MAX_LINE = 256;  // longest valid request is 207 bytes

// Error codes sent as "ERR <code> <reason>" (firmware/protocol/README.md).
const int E_LINE_TOO_LONG = 1, E_UNKNOWN = 2, E_BAD_DIGEST = 3, E_BAD_DOMAIN = 4, E_BAD_NONCE = 5;
const int E_BAD_SESSION = 6, E_BAD_EPOCH = 7, E_REPLAY = 8, E_EPOCH_STALE = 9;
const int E_CHIP_FAILED = 12, E_SELF_TEST = 14;

bool identityReady = false;
uint8_t chipSerial[9];
uint8_t eatPub[64];
uint8_t eatKid[32];
bool shaOk = false;

// Returns nullptr on success, or the reason to report with E_CHIP_FAILED.
const char* loadIdentity() {
  if (identityReady) return nullptr;
  if (!chip::serial(chipSerial)) return "chip_failed_serial";
  if (!chip::publicKeyEat(eatPub)) return "chip_failed_pubkey_eat";
  sha256(eatPub, 64, eatKid);
  identityReady = true;
  return nullptr;
}

// Freshness is kept in RAM only, so a reset forgets it (the verifier's ledger is the defence).
// Index 0 = SIGN_TRACE, 1 = SIGN_EAT. Updated only after a signature was produced.
bool haveNonce[2] = {false, false};
uint8_t lastNonce[2][32];
uint32_t maxEpoch = 0;

void recordFresh(int kind, const uint8_t* nonce, uint32_t epoch) {
  memcpy(lastNonce[kind], nonce, 32);
  haveNonce[kind] = true;
  if (epoch > maxEpoch) maxEpoch = epoch;
}

void printHex(const uint8_t* b, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (b[i] < 0x10) Serial.print('0');
    Serial.print(b[i], HEX);
  }
}

void replyOk(const uint8_t* data, size_t n) {
  Serial.print("OK ");
  printHex(data, n);
  Serial.print('\n');
}

void replyErr(int code, const char* reason) {
  Serial.print("ERR ");
  Serial.print(code);
  Serial.print(' ');
  Serial.print(reason);
  Serial.print('\n');
}

int hexValue(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool parseHex(const char* s, uint8_t* out, size_t n) {
  if (strlen(s) != 2 * n) return false;
  for (size_t i = 0; i < n; i++) {
    int hi = hexValue(s[2 * i]), lo = hexValue(s[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = (hi << 4) | lo;
  }
  return true;
}

bool validSession(const char* s) {
  size_t n = strlen(s);
  if (n < 1 || n > EAT_MAX_SESSION) return false;
  for (size_t i = 0; i < n; i++) {
    if (!isAlphaNumeric(s[i]) && !strchr("._:-", s[i])) return false;  // s[i] is never '\0' here
  }
  return true;
}

bool parseEpoch(const char* s, uint32_t* out) {
  size_t n = strlen(s);
  if (n < 1 || n > 10) return false;
  if (n > 1 && s[0] == '0') return false;
  if (strspn(s, "0123456789") != n) return false;
  uint64_t v = strtoull(s, nullptr, 10);
  if (v > 0xFFFFFFFFULL) return false;
  *out = (uint32_t)v;
  return true;
}

// Splits on single spaces, in place. Returns the token count (more than max means too many).
int tokenize(char* line, char** tok, int max) {
  int n = 0;
  char* p = line;
  while (true) {
    if (n < max) tok[n] = p;
    n++;
    char* sp = strchr(p, ' ');
    if (!sp) break;
    *sp = '\0';
    p = sp + 1;
  }
  return n;
}

uint8_t payloadBuf[256];
uint8_t protBuf[48];
uint8_t coseBuf[EAT_MAX_COSE + 12];  // holds the Sig_structure first, then the COSE_Sign1

// Leaves the COSE_Sign1 in coseBuf. Returns nullptr on success, or the reason for E_CHIP_FAILED.
const char* buildSignedEat(const uint8_t* nonce, const char* session, uint32_t epoch, const uint8_t* digest,
                           size_t* coseLen) {
  const char* failed = loadIdentity();
  if (failed) return failed;
  size_t pl = eatBuildPayload(payloadBuf, sizeof payloadBuf, nonce, session, epoch, digest, chipSerial);
  size_t prl = eatBuildProtected(protBuf, sizeof protBuf, eatKid);
  if (pl == 0 || prl == 0) return "eat_build_failed";
  size_t sl = eatBuildSigStructure(coseBuf, sizeof coseBuf, protBuf, prl, payloadBuf, pl);
  if (sl == 0) return "eat_build_failed";
  uint8_t hash[32], sig[64];
  sha256(coseBuf, sl, hash);
  if (!chip::signEat(hash, sig)) return "chip_failed_sign_eat";
  size_t cl = eatBuildCose(coseBuf, sizeof coseBuf, protBuf, prl, payloadBuf, pl, sig);
  if (cl == 0 || cl > EAT_MAX_COSE) return "eat_build_failed";
  *coseLen = cl;
  return nullptr;
}

// SIGN_TRACE (kind 0) and SIGN_EAT (kind 1): tok = name, domain, nonce, session, epoch, digest.
void handleSign(int kind, char** tok) {
  uint8_t nonce[32], digest[32], out[64];
  uint32_t epoch;
  // Checks run in the order of the error table; the first failure is reported.
  if (strcmp(tok[1], kind == 0 ? "TRACE1" : "EAT1") != 0) return replyErr(E_BAD_DOMAIN, "bad_domain");
  if (!parseHex(tok[2], nonce, 32)) return replyErr(E_BAD_NONCE, "bad_nonce");
  if (!validSession(tok[3])) return replyErr(E_BAD_SESSION, "bad_session");
  if (!parseEpoch(tok[4], &epoch)) return replyErr(E_BAD_EPOCH, "bad_epoch");
  if (!parseHex(tok[5], digest, 32)) return replyErr(E_BAD_DIGEST, "digest_must_be_64_hex");
  if (haveNonce[kind] && memcmp(lastNonce[kind], nonce, 32) == 0) return replyErr(E_REPLAY, "nonce_replayed");
  if (epoch < maxEpoch) return replyErr(E_EPOCH_STALE, "epoch_stale");

  if (kind == 0) {
    if (!chip::signTrace(digest, out)) return replyErr(E_CHIP_FAILED, "chip_failed_sign_trace");
    recordFresh(0, nonce, epoch);
    return replyOk(out, 64);
  }
  if (!shaOk) return replyErr(E_SELF_TEST, "sha_self_test_failed");
  size_t coseLen = 0;
  const char* failed = buildSignedEat(nonce, tok[3], epoch, digest, &coseLen);
  if (failed) return replyErr(E_CHIP_FAILED, failed);
  recordFresh(1, nonce, epoch);
  replyOk(coseBuf, coseLen);
}

void handleLine(char* line) {
  char* tok[7];
  int n = tokenize(line, tok, 7);
  uint8_t out[64];
  if (n == 1 && strcmp(tok[0], "PUBKEY") == 0) {
    if (chip::publicKeyTrace(out)) replyOk(out, 64); else replyErr(E_CHIP_FAILED, "chip_failed_pubkey");
    return;
  }
  if (n == 1 && strcmp(tok[0], "PUBKEY_EAT") == 0) {
    const char* failed = loadIdentity();
    if (!failed) replyOk(eatPub, 64); else replyErr(E_CHIP_FAILED, failed);
    return;
  }
  if (n == 6 && strcmp(tok[0], "SIGN_TRACE") == 0) return handleSign(0, tok);
  if (n == 6 && strcmp(tok[0], "SIGN_EAT") == 0) return handleSign(1, tok);
  replyErr(E_UNKNOWN, "unknown_request");
}

char line[MAX_LINE + 1];
size_t lineLen = 0;
bool discarding = false;

void setup() {
  Serial.begin(115200);
  while (!Serial && millis() < 3000) {
  }
  chip::begin();  // a chip missing now is started on first use
  shaOk = sha256SelfTest();
  Serial.print("READY trace_signer\n");
}

void loop() {
  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\r') continue;
    if (c != '\n') {
      if (lineLen < MAX_LINE) line[lineLen++] = c;
      else discarding = true;
      continue;
    }
    line[lineLen] = '\0';
    if (discarding) replyErr(E_LINE_TOO_LONG, "line_too_long");
    else handleLine(line);
    lineLen = 0;
    discarding = false;
  }
}
