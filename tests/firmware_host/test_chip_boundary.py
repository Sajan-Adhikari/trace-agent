"""The chip boundary of trace_signer, no board needed: only chip.cpp reaches the ArduinoECCX08 library,
and only through the calls and slots the broker needs.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SKETCH = ROOT / "firmware" / "uno-r4" / "trace_signer"
SOURCE_SUFFIXES = {".ino", ".h", ".cpp", ".c"}
ALLOWED_CALLS = {"begin", "serialNumber", "generatePublicKey", "ecSign"}
SLOT_CALLS = {"generatePublicKey", "ecSign"}
ALLOWED_SLOTS = {"SLOT_TRACE", "SLOT_EAT"}


def code_only(path: Path) -> str:
    text = re.sub(r"/\*.*?\*/", "", path.read_text(), flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def library_calls() -> list[tuple[str, str]]:
    """(function, first argument) of every call on chip.cpp's private library object."""
    calls = re.findall(r"\bsigner\s*\.\s*(\w+)\s*\(([^)]*)\)", code_only(SKETCH / "chip.cpp"))
    return [(name, args.split(",")[0].strip()) for name, args in calls]


def test_only_chip_cpp_reaches_the_library():
    others = [p for p in SKETCH.iterdir() if p.suffix in SOURCE_SUFFIXES and p.name != "chip.cpp"]
    assert [p.name for p in others if "ECCX08" in code_only(p)] == []


def test_chip_cpp_does_not_use_the_library_global_object():
    assert not re.search(r"\bECCX08\s*\.", code_only(SKETCH / "chip.cpp"))


def test_chip_cpp_calls_only_read_and_sign_functions():
    assert {name for name, _ in library_calls()} <= ALLOWED_CALLS


def test_chip_cpp_signs_and_reads_keys_only_on_fixed_slots():
    assert [(n, slot) for n, slot in library_calls() if n in SLOT_CALLS and slot not in ALLOWED_SLOTS] == []
