"""File mutations of a run bundle for the tamper and appraisal suites.
Each takes a copy of a run directory and changes exactly one thing.
"""
from pathlib import Path


def edit_lines(path: Path, fn) -> None:
    lines = path.read_text().splitlines()
    path.write_text("\n".join(fn(lines)) + "\n")


def decision_index(lines: list[str]) -> int:
    """The first OCSF event with a decision: a denial if the run has one (an attack scenario), else an
    allowed request."""
    flat = [l.replace(" ", "") for l in lines]
    return next((i for i, l in enumerate(flat) if '"action":"Denied"' in l),
                next(i for i, l in enumerate(flat) if '"action":"Allowed"' in l))


def delete_decision_event(d):
    edit_lines(d / "ocsf.jsonl", lambda ls: ls[:decision_index(ls)] + ls[decision_index(ls) + 1:])


def mutate_policy(d):
    p = d / "effective-policy.txt"
    p.write_text(p.read_text().replace("/etc", "/etX", 1))


def flip_byte(rel_path: str):
    def mutate(d):
        p = d / rel_path
        data = bytearray(p.read_bytes())
        data[len(data) // 2] ^= 0x01
        p.write_bytes(bytes(data))
    return mutate


def delete_file(rel_path: str):
    return lambda d: (d / rel_path).unlink()
