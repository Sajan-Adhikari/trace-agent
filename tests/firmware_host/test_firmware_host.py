"""Host test of the firmware's pure code (sha256.h, eat_cose.h), no board needed.
SHA-256 equals hashlib, and the C++ EAT bytes are identical to tests/vectors/eat_v1.json.
"""
import hashlib
import json
import random
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads((ROOT / "tests" / "vectors" / "eat_v1.json").read_text())
# Vectors that are deliberately malformed EATs (the builder is not meant to produce them).
NOT_BUILDABLE = {"wrong_profile", "tampered_payload", "extra_claim", "claims_out_of_order", "swversion_plain_string"}
BUILDABLE = [c for c in VECTORS["cases"] if c["name"] not in NOT_BUILDABLE]
RANDOM_SEED = 20261010


@pytest.fixture(scope="module")
def host_test(tmp_path_factory):
    """Compile host_test.cpp; returns run(script) -> output lines."""
    exe = tmp_path_factory.mktemp("firmware-host") / "host_test"
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O1", "-o", str(exe),
                    str(ROOT / "tests" / "firmware_host" / "host_test.cpp")], check=True)

    def run(script: str) -> list[str]:
        return subprocess.run([str(exe)], input=script, capture_output=True, text=True, check=True).stdout.split("\n")[:-1]
    return run


def test_boot_known_answer_tests_pass(host_test):
    """abc, and the 448-bit message."""
    assert host_test("selftest\n") == ["1"]


def test_sha256_equals_hashlib_on_lengths_0_to_300_and_random_inputs(host_test):
    rnd = random.Random(RANDOM_SEED)
    msgs = [bytes(rnd.randrange(256) for _ in range(n)) for n in range(301)]
    msgs += [bytes(rnd.randrange(256) for _ in range(rnd.randrange(301, 5000))) for _ in range(40)]

    got = host_test("".join(f"sha {m.hex()}\n" for m in msgs))

    bad = [len(m) for m, g in zip(msgs, got) if g != hashlib.sha256(m).hexdigest().upper()]
    assert not bad, f"mismatch at lengths {bad[:5]}"


@pytest.mark.parametrize("case", BUILDABLE, ids=lambda c: c["name"])
def test_cose_is_byte_identical_to_the_vector(host_test, case):
    i = case["inputs"]
    kid = case["protected"][-64:]  # last 32 bytes of the protected header
    out = host_test(f"cose {i['nonce']} {i['session']} {i['epoch']} {i['digest']} {i['serial']} {kid} {case['signature']}\n")[0]
    payload, protected, sig_structure, cose = out.split("|")
    assert payload == case["payload"]
    assert protected == case["protected"]
    assert sig_structure == case["sig_structure"]
    assert cose == case["cose_sign1"]
