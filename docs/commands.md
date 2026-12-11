# Commands

Every command this project needs, written from the scripts and binaries themselves. Run them
from the repository root:

```bash
cd ~/Projects/trace-agent
```

`$R` below means `rae/target/release/rae`. Every `rae` command takes `--state-dir DIR`
(default `rae/state`, the real ledger) and prints JSON.

---

## 1. Install (once per Mac)

Tools (Colima, Docker CLI, OPA, arduino-cli, jq, gh, syft, OpenShell):

```bash
brew bundle
```

Needed first: Apple's Command Line Tools (`xcode-select --install`), free disk for the
4 GB sandbox image and a VM disk of up to 25 GB, and a network connection to pull the image.
The versions the project was tested with are in `sbom/README.md`.

Not in the `Brewfile`, install them yourself: Rust 1.85 or newer (rustup.rs) and Python 3.14.

Rust, for the RAE (from rustup.rs), then the two binaries `rae` and `trace-verify`:

```bash
cargo build --release --manifest-path rae/Cargo.toml
```

Two Python environments, kept apart:

```bash
python3.14 -m venv .trace_env && .trace_env/bin/pip install -r requirements.txt
python3.14 -m venv .cmcp_env && .cmcp_env/bin/pip install -r gateway/requirements.txt
```

`.trace_env` runs the builder, signers, reference values and tests; `.cmcp_env` runs the cMCP
gateway (`.cmcp_env/bin/cmcp`).

Start the container VM and OpenShell (sized for the 8 GB Mac):

```bash
colima start --cpu 2 --memory 3 --disk 25
brew services start nvidia/openshell/openshell
```

Then set up the keys (section 2) and flash the board (section 3).

## 2. Keys

The verifier reads every key from `trust/keys/`; private keys stay in `secrets/` (ignored by git).

| File | Used for | Made by |
|---|---|---|
| `trust/keys/ecc608-0x36-slot2.jwk.json` | record signature (hardware) | `enroll_ecc608_key.py --slot 2` |
| `trust/keys/ecc608-0x36-slot0.jwk.json` | device EAT signature | `enroll_ecc608_key.py --slot 0` |
| `secrets/trace_signing_key.pem` | software signer (Ed25519, private) | `openssl genpkey` |
| `trust/keys/verifier_public_key.pem` | software signer (public) | `openssl pkey -pubout` |

Enroll the board's two keys (the board must run `trace_signer`, section 3). The script refuses
a key that differs from the 2026-10-04 identity dump or from an existing enrollment.
The tracked enrollments are the original board's; for another board see `docs/hardware-bringup.md`,
"Setting up another board":

```bash
.trace_env/bin/python scripts/enroll_ecc608_key.py --slot 2
.trace_env/bin/python scripts/enroll_ecc608_key.py --slot 0
```

Software key, needed for `--signer software` and by the Python tests. macOS's own `openssl`
(LibreSSL) cannot make an Ed25519 key, so the commands name Homebrew's. `secrets/` is not in a
fresh clone, so make it first:

```bash
mkdir -p secrets
"$(brew --prefix openssl@3)/bin/openssl" genpkey -algorithm ed25519 -out secrets/trace_signing_key.pem
"$(brew --prefix openssl@3)/bin/openssl" pkey -in secrets/trace_signing_key.pem -pubout -out trust/keys/verifier_public_key.pem
```

## 3. Board and firmware

Read `docs/hardware-bringup.md` ("Golden rule") before touching the board. The firmware
reaches the chip only through `chip.h`/`chip.cpp`.

Compile and flash in one go: `upload` sends the last build, so never upload without compiling
first.

```bash
arduino-cli board list
arduino-cli compile --profile unor4wifi firmware/uno-r4/trace_signer
arduino-cli upload --profile unor4wifi -p /dev/cu.usbmodemXXXX firmware/uno-r4/trace_signer
```

Check the board answers. This prints both key thumbprints and signs one test digest at epoch 1:

```bash
.trace_env/bin/python evidence/signing/board.py [--port /dev/cu.usbmodemXXXX]
```

Regenerate or check the EAT test vectors (`tests/vectors/eat_v1.json`):

```bash
.trace_env/bin/python scripts/gen_eat_vectors.py --check
```

If the board stops answering (the runner says so), unplug and replug it.

## 4. Before each working session

```bash
colima status || colima start --cpu 2 --memory 3 --disk 25
openshell status
df -h /
```

If `openshell status` cannot connect: `brew services restart nvidia/openshell/openshell`.

Check everything a session needs in one go (starts and changes nothing; exit 0 when all pass):

```bash
./scripts/preflight.sh [--signer hardware|software] [--port PORT]
```

It checks Colima, the OpenShell gateway, both virtual environments, the RAE binary, OPA, port 8443,
the agent's state in the ledger and, unless `--signer software`, that the board answers. Each failed
check prints its fix. It does not check the approved reference values; the runner does.

## 5. Run a session

```bash
./scripts/run_fixture_session.sh [--scenario NAME] [--signer hardware|software] [--port PORT]
```

- `--scenario`: `normal` (default), `read-outside`, `write-outside`, `unregistered-tool`,
`network`. The list is the keys of `SCENARIOS` in
`sandbox/gateway-fixture/fixture.py`, read from its source; the fixture is never run on the host.
- `--signer`: `hardware` (default) stops before any sandbox if no board answers;
`software` signs with the Ed25519 key and can never earn `allow`.
- `--port`: the board's serial port, when more than one `/dev/cu.usbmodem*` exists.

What it does, in order: checks the board answers; preflight (Colima, OpenShell, builds the RAE,
port 8443 free); builds the tool catalog; checks the approved reference values; `rae session open`
(the challenge); starts cMCP on 127.0.0.1:8443; creates the sandbox from the pinned image;
runs the fixture; collects the OCSF log, effective policy and cMCP claim and audit; builds and
signs the session record; `rae appraise`; then deletes the sandbox, or on `quarantine` keeps
it stopped in `<run>/preserved/`.

The runner is a short driver; each printed stage is one function in `scripts/stages/`:

| File | Stages |
|---|---|
| `check.sh` | scenario and signer, preflight, gateway preparation, reference values |
| `open.sh` | the RAE's challenge and the run directory |
| `run.sh` | cMCP, the sandbox, the agent |
| `collect.sh` | evidence from outside the sandbox |
| `sign.sh` | the session record and its signature |
| `judge.sh` | `rae appraise` and the verdict line |

The verdict on the sandbox is in `scripts/lib/sandbox_verdict.sh`. A stage cannot be run on its
own: one process owns a session, so a stopped session is still appraised once.

Output: `runs/<session>/`, logs in `runs/<session>/logs/`. Exit 0 only when the record was built
and appraised.

Environment variables the runner reads:

| Variable | Effect |
|---|---|
| `RAE_STATE_DIR` | use another ledger (tests) |
| `RAE_BIN` | use another `rae` binary (skips the automatic build) |
| `KEEP_SANDBOX=1` | leave the sandbox running when the outcome is not `quarantine` |
| `STEP=1` | wait for Enter before each stage (walk-throughs); after the session opens, each pause shows the seconds used of the 900 s window |
| `TRACE_PRE_APPRAISAL_HOOK=PROG` | run `PROG <run-dir>` before the appraisal (demos and tests only) |

## 6. Check a run

Verify the signed record and every file it names (exit 0 OK, 1 findings, 2 usage):

```bash
rae/target/release/trace-verify runs/<session> [--state-dir rae/state] [--keys-dir trust/keys] [--now SECONDS]
```

With `--state-dir` it also checks the RAE issued this session with this nonce.

Appraise without recording anything, for example on a copy of a run you have edited. It lists every
finding, including the freshness checks against the ledger (issued here, no outcome yet, inside
900 s, current epoch), and the outcome they lead to:

```bash
cp -R runs/<session> /tmp/tampered && $R appraise /tmp/tampered --dry-run
```

`$R appraise RUN` without `--dry-run` records the outcome in the real ledger, and a second
appraisal of the same run is a replay that quarantines the agent. The runner already appraises
each run once.

## 7. Ledger and agent state

Read-only:

```bash
$R session list [--agent gateway-fixture]
$R session show <session>
$R agent list
$R agent show gateway-fixture
$R epoch show
```

These change the real agent's state. Ask before running them on `rae/state`:

```bash
$R agent quarantine gateway-fixture --reason TEXT [--session SESSION]...
$R epoch raise --reason TEXT
$R outcome record --session SESSION --outcome allow|restrict|deny|quarantine [--check TEXT]... [--evidence JSON]
```

## 8. Lease and publish

Only an `allow` gets a lease (600 s, needs approval). Review what an approval would release:

```bash
./scripts/publish_result.sh <session> --review
```

It prints the lease, the result's digest and text, and the exact approve command. Approving is a
person's step:

```bash
$R lease approve <lease-id> --capability publish_result --by <name>
```

Then publish: the agent sends one `publish_result` from a fresh publish sandbox, and the tool
server writes `published/<session>/`:

```bash
./scripts/publish_result.sh <session> [--lease <lease-id>] [--run-dir <dir>]
```

Check a lease at any time:

```bash
$R lease check <lease-id> [--capability publish_result]
```

Publish evidence (unsigned) goes to `runs/<session>/publish/<time>/`. `PUBLISHED_DIR` changes
where results are published (tests).

## 9. Quarantine and recovery

A quarantined agent gets no new challenge. Recover it (raises the real epoch; ask first):

```bash
scripts/recover_agent.sh gateway-fixture
```

It runs `rae agent recover-begin`, deletes the kept sandboxes and checks they are gone,
`rae agent sandbox-rebuilt`, then `rae agent recover-complete`. The agent ends `restricted` at
the new epoch; the next `allow` session restores it.

## 10. Reference values

The runner refuses a session when the sandbox policy, fixture script, tool catalog, Cedar bundle,
OPA bundle or image differs from `trust/reference-values.json`.

```bash
.trace_env/bin/python evidence/reference_values.py check --fixture gateway --image sha256:<digest>
.trace_env/bin/python evidence/reference_values.py approve --fixture gateway|gateway-publish|all [--image sha256:<digest>]
```

`check` exits 0 on a match, 1 on a mismatch and 2 on an error. `approve` prints each change and
rewrites the file, so git shows every approval. After an approval, the recorded runs the tests
replay must be made again on hardware.

## 11. Gateway by hand

The runner does all of this; use it only to debug cMCP.

```bash
.trace_env/bin/python gateway/build_catalog.py
.trace_env/bin/python gateway/gateway_ctl.py start [--log FILE]
.trace_env/bin/python gateway/gateway_ctl.py session
.trace_env/bin/python gateway/gateway_ctl.py collect --out DIR
.trace_env/bin/python gateway/gateway_ctl.py stop
```

`build_catalog.py` writes `gateway/state/catalog.json` and prints its digest. `collect` closes the
one cMCP session (its signed claim) and saves `cmcp-claim.json` and `cmcp-audit.json`.

## 13. Tests

```bash
(cd rae && cargo test --release)          # add --no-fail-fast to see every failing test file
opa test rae/policy/
.trace_env/bin/python -m pytest tests
```

Python tests that need the board or a live sandbox are skipped unless asked for:

| Option | Runs |
|---|---|
| `--board` | the board suites (freshly plugged board) |
| `--board-freshness raise` | part 1 of the freshness test; raises the board's epoch, then unplug and replug |
| `--board-freshness after-reset` | part 2, after the replug |
| `--sandbox` | the test that creates a real OpenShell sandbox |
| `--port PORT` | the board's serial port |
| `--run DIR` | check this run instead of the newest suitable one |

## 14. Demos

The acceptance tests of SRS 8.5, one at a time (`uat1` to `uat7`; no argument lists them). `uat2`,
`uat5` and `uat7` only read: `uat5` appraises copies with `--dry-run`. `uat1` and `uat4` record
sessions; run `uat3` within 600 s of `uat1`, and approve the lease yourself when it pauses. `uat6`
runs `recovery_demo.sh` below and asks first:

```bash
scripts/demos/acceptance_demo.sh uat1
scripts/demos/acceptance_demo.sh uat4 network
```

Recovery and re-entry on the real ledger with the board. Raises the real epoch; ask first.
Logs go to `evidence/demos/recovery-<time>/`:

```bash
scripts/demos/recovery_demo.sh
```

Tampered OCSF log, through the pre-appraisal hook. It quarantines the real agent (recover with
section 9); ask first:

```bash
TRACE_PRE_APPRAISAL_HOOK=scripts/demos/tamper_ocsf.sh ./scripts/run_fixture_session.sh
```

cMCP's 10-call limit: copy `scripts/demos/fixture_call_limit.py` over the fixture, approve,
run, then restore and re-approve (each step changes a reference value):

```bash
cp scripts/demos/fixture_call_limit.py sandbox/gateway-fixture/fixture.py
.trace_env/bin/python evidence/reference_values.py approve --fixture gateway
./scripts/run_fixture_session.sh
git checkout -- sandbox/gateway-fixture/fixture.py
.trace_env/bin/python evidence/reference_values.py approve --fixture gateway
```

## 15. Clean up

```bash
openshell sandbox list
openshell sandbox delete <name>
.trace_env/bin/python gateway/gateway_ctl.py stop
lsof -nP -iTCP:8443 -sTCP:LISTEN
colima stop
```

Do not delete a stopped `fixture-*` sandbox from a quarantined session by hand:
`recover_agent.sh` deletes it and records that it did.
