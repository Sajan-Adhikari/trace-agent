#!/usr/bin/env python3
"""Control the cMCP gateway for a fixture session, from the host: start, stop, session, collect.
The port is always the `listen_addr` of the directory's cmcp-config.yaml.
"""
import argparse
import json
import os
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CMCP = ROOT / ".cmcp_env" / "bin" / "cmcp"
DEFAULT_DIR = ROOT / "gateway"
PID_FILE = "state/cmcp.pid"
AUDIT_DB = "state/audit.db"
CONFIG = "cmcp-config.yaml"


class GatewayError(RuntimeError):
    pass


def http(method: str, url: str, body: dict | None = None, timeout: float = 30) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data, {"Content-Type": "application/json"}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        with exc:
            raw = exc.read()
        try:
            return exc.code, json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return exc.code, {"raw": raw.decode(errors="replace")}


def listen_port(gw_dir: Path) -> int:
    config = gw_dir / CONFIG
    try:
        text = config.read_text()
    except OSError as exc:
        raise GatewayError(f"cannot read {config}: {exc.strerror}") from None
    match = re.search(r'^listen_addr:\s*"?127\.0\.0\.1:(\d+)"?\s*$', text, re.MULTILINE)
    if not match:
        raise GatewayError(f"{config}: no listen_addr on 127.0.0.1")
    return int(match.group(1))


def healthy(port: int) -> bool:
    try:
        return http("GET", f"http://127.0.0.1:{port}/health", timeout=2)[0] == 200
    except OSError:
        return False


def port_in_use(port: int) -> bool:
    """True if anything at all accepts connections on 127.0.0.1:port, cMCP or not."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def start(gw_dir: Path, log: Path | None = None, wait_s: float = 30) -> int:
    if not CMCP.exists():
        raise GatewayError(f"{CMCP.relative_to(ROOT)} missing: create .cmcp_env from gateway/requirements.txt")
    port = listen_port(gw_dir)
    if port_in_use(port):
        raise GatewayError(f"port {port} on 127.0.0.1 is already in use; stop whatever listens there first")
    out = open(log, "ab") if log else subprocess.DEVNULL
    try:
        proc = subprocess.Popen(
            [str(CMCP), "start", "--config", CONFIG],
            cwd=gw_dir, env={**os.environ, "CMCP_DEV_MODE": "1"},
            stdout=out, stderr=subprocess.STDOUT, start_new_session=True,
        )
    finally:
        if log:
            out.close()   # cMCP holds its own copy of the descriptor
    (gw_dir / PID_FILE).parent.mkdir(parents=True, exist_ok=True)
    (gw_dir / PID_FILE).write_text(f"{proc.pid}\n")
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise GatewayError(f"cMCP exited during start-up (code {proc.returncode}); see its log")
        if healthy(port):
            return proc.pid
        time.sleep(0.3)
    stop(gw_dir)
    raise GatewayError(f"cMCP did not answer /health on 127.0.0.1:{port} within {wait_s:.0f} s")


def stop(gw_dir: Path) -> bool:
    pid_file = gw_dir / PID_FILE
    if not pid_file.exists():
        return False
    pid = int(pid_file.read_text().strip())
    try:
        os.killpg(pid, signal.SIGTERM)
        # Wait up to 5 s: signal 0 raises ProcessLookupError once the group is gone,
        # which leaves the loop through the except below.
        for _ in range(50):
            reap(pid)
            os.killpg(pid, 0)
            time.sleep(0.1)
        os.killpg(pid, signal.SIGKILL)
        reap(pid)
    except (ProcessLookupError, PermissionError):
        # Gone. PermissionError: macOS refuses to signal a group whose leader has
        # exited and is waiting to be reaped.
        reap(pid)
    pid_file.unlink(missing_ok=True)
    return True


def reap(pid: int) -> None:
    """Collect the exit status if cMCP is this process's own child (the tests start it
    in-process); a no-op when `start` ran in another process."""
    try:
        os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        pass


def session_id(gw_dir: Path) -> str:
    """The one cMCP session that holds tool calls in this gateway's audit store."""
    db_path = gw_dir / AUDIT_DB
    if not db_path.exists():
        raise GatewayError(f"no cMCP audit store at {db_path}")
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = db.execute(
            "SELECT DISTINCT session_id FROM audit_entries "
            "WHERE entry_type IN ('tool_call', 'egress_denied')"
        ).fetchall()
    finally:
        db.close()
    if len(rows) != 1:
        raise GatewayError(f"expected exactly one cMCP session with tool calls, found {len(rows)}")
    return rows[0][0]


def collect(gw_dir: Path, out_dir: Path) -> dict:
    sid = session_id(gw_dir)
    port = listen_port(gw_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    code, claim = http("POST", f"http://127.0.0.1:{port}/sessions/{sid}/close")
    if code != 200 or "signature" not in claim:
        raise GatewayError(f"closing cMCP session {sid} returned HTTP {code}: {json.dumps(claim)[:200]}")
    code, export = http("GET", f"http://127.0.0.1:{port}/audit/export?session_id={sid}")
    if code != 200 or "entries" not in export:
        raise GatewayError(f"audit export for {sid} returned HTTP {code}: {json.dumps(export)[:200]}")
    (out_dir / "cmcp-claim.json").write_text(json.dumps(claim, indent=2) + "\n")
    (out_dir / "cmcp-audit.json").write_text(json.dumps(export, indent=2) + "\n")
    return {"session_id": sid, "audit_entries": len(export["entries"])}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["start", "stop", "session", "collect"])
    ap.add_argument("--dir", type=Path, default=DEFAULT_DIR)
    ap.add_argument("--log", type=Path)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    gw_dir = args.dir.resolve()
    try:
        if args.command == "start":
            print(f"cMCP started (pid {start(gw_dir, args.log)}) on 127.0.0.1:{listen_port(gw_dir)}")
        elif args.command == "stop":
            print("cMCP stopped" if stop(gw_dir) else "cMCP was not running (no pid file)")
        elif args.command == "session":
            print(session_id(gw_dir))
        else:
            if args.out is None:
                ap.error("collect needs --out")
            info = collect(gw_dir, args.out)
            print(f"cMCP session {info['session_id']}: claim + {info['audit_entries']} audit entries -> {args.out}")
    except GatewayError as exc:
        print(f"gateway: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
