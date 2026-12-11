"""Hardware test (`--board`, freshly plugged): the broker answers every malformed request with its ERR code.
Nothing is signed, so the board's freshness state does not change.
"""
import pytest

from board import BoardError

pytestmark = pytest.mark.board

N = "AB" * 32          # a valid nonce
S = "sess-1"           # a valid session
E = "0"                # a valid epoch
D = "CD" * 32          # a valid digest
LINE_LIMIT = 256


def trace(domain="TRACE1", nonce=N, session=S, epoch=E, digest=D, name="SIGN_TRACE"):
    return f"{name} {domain} {nonce} {session} {epoch} {digest}"


@pytest.fixture(scope="module")
def still_answers(signer):
    """A function: does the board still return the same public keys? (a bad request must not wedge it)"""
    reference, reference_eat = signer.public_key(), signer.public_key_eat()

    def check() -> bool:
        try:
            return signer.public_key() == reference and signer.public_key_eat() == reference_eat
        except BoardError:
            return False
    return check


def refused_with(signer, still_answers, request_line, code):
    reply = signer.raw(request_line) or "<no reply>"
    assert reply.startswith(f"ERR {code} "), f"got {reply!r}"
    assert still_answers(), "PUBKEY after it failed"


# code 2: a request the board does not know
def test_unknown_request_is_refused(signer, still_answers):
    refused_with(signer, still_answers, "SIGN slot=0", 2)


# code 2: a signing request needs exactly its five fields, separated by single spaces
FORMAT_MISTAKES = [
    ("missing field", lambda ok: ok.rsplit(" ", 1)[0]),
    ("extra field (slot choice)", lambda ok: ok + " 0"),
]


@pytest.mark.parametrize("mistake", [m[1] for m in FORMAT_MISTAKES], ids=[m[0] for m in FORMAT_MISTAKES])
def test_sign_trace_keeps_its_format(signer, still_answers, mistake):
    refused_with(signer, still_answers, mistake(trace()), 2)


# code 4: a signing request must carry its own command's domain label, exactly
def test_sign_trace_needs_its_domain(signer, still_answers):
    refused_with(signer, still_answers, trace("EAT1"), 4)


def test_sign_eat_needs_its_domain(signer, still_answers):
    refused_with(signer, still_answers, trace("TRACE1", name="SIGN_EAT"), 4)


# Format, codes 5, 6, 7, 3 and the check order are tested once, on SIGN_TRACE: SIGN_EAT runs the same
# checks. Only the domain differs per command.

# code 5: the nonce must be exactly 64 hex characters (32 bytes)
NONCE_MISTAKES = [
    ("too long (66 characters)", N + "AB"),
    ("not hex", "G" + N[1:]),
]


@pytest.mark.parametrize("nonce", [m[1] for m in NONCE_MISTAKES], ids=[m[0] for m in NONCE_MISTAKES])
def test_signing_request_needs_a_32_byte_nonce(signer, still_answers, nonce):
    refused_with(signer, still_answers, trace(nonce=nonce), 5)



# code 6: the session must be 1 to 48 characters from A-Z a-z 0-9 . _ : -
SESSION_MISTAKES = [
    ("a slash", "a/b"),
    ("too long (49 characters)", "a" * 49),
]


@pytest.mark.parametrize("session", [m[1] for m in SESSION_MISTAKES], ids=[m[0] for m in SESSION_MISTAKES])
def test_signing_request_needs_a_valid_session(signer, still_answers, session):
    refused_with(signer, still_answers, trace(session=session), 6)



# code 7: the epoch must be an unsigned decimal, one spelling per number, that fits 32 bits
EPOCH_MISTAKES = [
    ("a leading zero", "01"),
    ("negative", "-1"),
    ("2^32, one past the largest", "4294967296"),
    ("11 digits", "12345678901"),
]


@pytest.mark.parametrize("epoch", [m[1] for m in EPOCH_MISTAKES], ids=[m[0] for m in EPOCH_MISTAKES])
def test_signing_request_needs_a_valid_epoch(signer, still_answers, epoch):
    refused_with(signer, still_answers, trace(epoch=epoch), 7)



# code 3: the digest must be exactly 64 hex characters (one SHA-256)
DIGEST_MISTAKES = [
    ("too long (66 characters)", D + "CD"),
    ("not hex", "G" + D[1:]),
]


@pytest.mark.parametrize("digest", [m[1] for m in DIGEST_MISTAKES], ids=[m[0] for m in DIGEST_MISTAKES])
def test_signing_request_needs_a_32_byte_digest(signer, still_answers, digest):
    refused_with(signer, still_answers, trace(digest=digest), 3)



# check order: with two bad fields, the one checked first (README order) is reported.
# Each entry gives the two bad fields (from the other command's domain) and the expected code.
ORDER_CASES = [
    ("domain before nonce", lambda other: dict(domain=other, nonce="G" + N[1:]), 4),
    ("nonce before session", lambda other: dict(nonce="G" + N[1:], session="a/b"), 5),
    ("session before epoch", lambda other: dict(session="a/b", epoch="01"), 6),
    ("epoch before digest", lambda other: dict(epoch="01", digest="G" + D[1:]), 7),
]


@pytest.mark.parametrize("fields, code", [m[1:] for m in ORDER_CASES], ids=[m[0] for m in ORDER_CASES])
def test_signing_request_reports_the_first_bad_field(signer, still_answers, fields, code):
    refused_with(signer, still_answers, trace(**fields("EAT1")), code)




# code 1: a line longer than 256 bytes is discarded; one of exactly 256 is still read
@pytest.mark.parametrize("length, code", [(LINE_LIMIT, 2), (LINE_LIMIT + 1, 1)],
                         ids=[f"exactly {LINE_LIMIT} bytes (read, unknown)", f"{LINE_LIMIT + 1} bytes (too long)"])
def test_line_limit_is_256_bytes(signer, still_answers, length, code):
    refused_with(signer, still_answers, "X" * length, code)
