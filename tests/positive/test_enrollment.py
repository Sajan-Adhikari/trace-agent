"""The enrollment loader (evidence/signing/enrollment.py), no hardware: both real files load,
and every unusable file raises EnrollmentError on a temporary copy.
"""
import hashlib
import json

import pytest

import enrollment
from enrollment import EAT_KEY_PATH, RECORD_KEY_PATH, EnrollmentError
from p256_formats import jwk_to_raw_public_key


def test_record_key_loads_without_kid_or_serial():
    key = enrollment.load(RECORD_KEY_PATH)
    assert key.jwk == json.loads(RECORD_KEY_PATH.read_text())["jwk"]
    assert (key.kid, key.serial) == (None, None)


def test_eat_key_loads_with_its_kid_and_serial():
    data = json.loads(EAT_KEY_PATH.read_text())
    key = enrollment.load(EAT_KEY_PATH)
    assert key.jwk == data["jwk"] and key.thumbprint == data["thumbprint"]
    assert key.kid == bytes.fromhex(data["kid"]) == hashlib.sha256(jwk_to_raw_public_key(key.jwk)).digest()
    assert key.serial == bytes.fromhex(data["device"]["serial"])


def edited(tmp_path, source, change):
    """A copy of `source` with `change(data)` applied (or the raw text, if `change` returns a str)."""
    data = json.loads(source.read_text())
    out = change(data)
    path = tmp_path / source.name
    path.write_text(out if isinstance(out, str) else json.dumps(data))
    return path


def flip_last_x_char(data):
    x = data["jwk"]["x"]
    data["jwk"]["x"] = x[:-1] + ("A" if x[-1] != "A" else "B")


@pytest.mark.parametrize("source, change, match", [
    (RECORD_KEY_PATH, lambda d: d.pop("jwk"), "not a usable enrollment"),
    (RECORD_KEY_PATH, lambda d: "{ not json", "not a usable enrollment"),
    (RECORD_KEY_PATH, flip_last_x_char, "not a usable enrollment"),  # the edited point is off the curve
    (RECORD_KEY_PATH, lambda d: d.update(thumbprint="A" * 43), "thumbprint does not match"),
    (EAT_KEY_PATH, lambda d: d.update(kid="00" * 32), "kid is not SHA-256"),
    (EAT_KEY_PATH, lambda d: d["device"].update(serial="00" * 8), "serial must be 9 bytes"),
], ids=["missing-jwk", "broken-json", "edited-x", "wrong-thumbprint", "wrong-kid", "short-serial"])
def test_unusable_enrollment_is_refused(tmp_path, source, change, match):
    with pytest.raises(EnrollmentError, match=match):
        enrollment.load(edited(tmp_path, source, change))
