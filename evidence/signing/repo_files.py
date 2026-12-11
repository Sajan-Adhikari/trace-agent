"""Where the repository is, and how the signing code names the files it reads."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def rel(path: Path) -> str:
    return str(Path(path).relative_to(ROOT))


def shown(path: Path) -> str:
    """`path` for a message: relative for a repository file, as given otherwise (a test's temporary file)."""
    try:
        return rel(path)
    except ValueError:
        return str(path)
