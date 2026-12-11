// Host-side driver for the firmware's pure code (sha256.h, eat_cose.h); not part of the firmware.
// Commands on stdin (sha, selftest, cose), results on stdout, for a Python test to compare.
#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

#include "../../firmware/uno-r4/trace_signer/eat_cose.h"
#include "../../firmware/uno-r4/trace_signer/sha256.h"

static std::vector<uint8_t> unhex(const std::string& s) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < s.size(); i += 2) out.push_back((uint8_t)std::stoi(s.substr(i, 2), nullptr, 16));
  return out;
}
static void hex(const uint8_t* d, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%02X", d[i]);
}

int main() {
  std::string cmd;
  while (std::cin >> cmd) {
    if (cmd == "sha") {
      std::string h;
      std::getline(std::cin, h);
      h.erase(0, h.find_first_not_of(' '));
      auto d = unhex(h);
      uint8_t out[32];
      sha256(d.data(), d.size(), out);
      hex(out, 32);
      printf("\n");
    } else if (cmd == "selftest") {
      printf("%d\n", sha256SelfTest() ? 1 : 0);
    } else if (cmd == "cose") {
      std::string nonce, session, epoch, digest, serial, kid, sig;
      std::cin >> nonce >> session >> epoch >> digest >> serial >> kid >> sig;
      auto n = unhex(nonce), d = unhex(digest), s = unhex(serial), k = unhex(kid), g = unhex(sig);
      uint8_t payload[256], prot[64], ss[320], cose[400];
      size_t pl = eatBuildPayload(payload, sizeof payload, n.data(), session.c_str(), (uint32_t)std::stoull(epoch), d.data(), s.data());
      size_t prl = eatBuildProtected(prot, sizeof prot, k.data());
      size_t sl = eatBuildSigStructure(ss, sizeof ss, prot, prl, payload, pl);
      size_t cl = eatBuildCose(cose, sizeof cose, prot, prl, payload, pl, g.data());
      hex(payload, pl); printf("|"); hex(prot, prl); printf("|"); hex(ss, sl); printf("|"); hex(cose, cl); printf("\n");
    }
  }
  return 0;
}
