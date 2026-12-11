"""Finding the run bundles under runs that a test should check (`newest`)."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNS = ROOT / "runs"


BUILD_TYPE = "urn:trace-agent:gateway-session:v2"


def has_record(run: Path) -> bool:
    try:
        statement = json.loads((run / "session-provenance.json").read_text())
    except (OSError, ValueError):
        return False
    return ((run / "session-record.trace.json").exists()
            and statement.get("predicate", {}).get("buildDefinition", {}).get("buildType") == BUILD_TYPE)


def fixture_of(run: Path) -> str:
    return json.loads((run / "run.json").read_text()).get("fixture", "")


def scenario_of(run: Path) -> str:
    return json.loads((run / "run.json").read_text()).get("scenario", "normal")


def is_demo(run: Path) -> bool:
    """A demonstration run, never a clean one: its evidence was changed by a pre-appraisal hook, or its
    fixture was one of the demo scripts in scripts/demos/."""
    if (run / "pre-appraisal-hook.txt").exists():
        return True
    script = run / "snapshot" / "sandbox" / "gateway-fixture" / "fixture.py"
    if not script.is_file():
        return False
    demos = {hashlib.sha256(d.read_bytes()).digest() for d in (ROOT / "scripts" / "demos").glob("*.py")}
    return hashlib.sha256(script.read_bytes()).digest() in demos


def newest(fixture: str = "gateway", *, scenario: str = "normal", hardware: bool | None = None) -> Path:
    """The newest run with a record of `fixture` and `scenario`; `hardware` picks runs with (True) or
    without (False) a device EAT. Demonstration runs are skipped."""
    def matches(p: Path) -> bool:
        return (has_record(p) and (p / "run.json").exists() and fixture_of(p) == fixture
                and scenario_of(p) == scenario and not is_demo(p)
                and (hardware is None or (p / "session-record.eat.cbor").exists() == hardware))
    found = sorted(p for p in RUNS.iterdir() if matches(p))
    if not found:
        kind = {True: "hardware ", False: "software ", None: ""}[hardware]
        hint = "./scripts/run_fixture_session.sh" + (" --signer software" if hardware is False else "") + (
            "" if scenario == "normal" else f" --scenario {scenario}")
        raise FileNotFoundError(f"no {kind}{fixture} run of scenario {scenario} with a record under "
                                f"runs/: run {hint}")
    return found[-1]
