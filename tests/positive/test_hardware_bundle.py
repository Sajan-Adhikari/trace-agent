"""The newest hardware-signed session record (or `--run`) and its device EAT verify offline."""
import json

import pytest

from rust_verify import check_bundle


@pytest.fixture(scope="module")
def record(hardware_run):
    return json.loads((hardware_run / "session-record.trace.json").read_text())


def test_bundle_verifies_with_its_eat(hardware_run, record):
    assert (hardware_run / "session-record.eat.cbor").exists()
    assert check_bundle(hardware_run, now=record["iat"]) == []
