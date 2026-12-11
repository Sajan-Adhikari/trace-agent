"""Reference EAT bytes for the hardware tests: what SIGN_EAT must return for given inputs.
Built like scripts/gen_eat_vectors.py, but with the board's kid and serial.
"""

import cbor2

import gen_eat_vectors as g

SERIAL = g.SERIAL


def expected_parts(nonce: bytes, session: str, epoch: int, digest: bytes, kid: bytes, serial: bytes = SERIAL):
    """(protected header, payload, Sig_structure) exactly as eat-claims.md defines them."""
    protected = cbor2.dumps({1: -7, 4: kid})
    payload = cbor2.dumps(g.claims(nonce, session, epoch, digest, serial=serial))
    sig_structure = cbor2.dumps(["Signature1", protected, b"", payload])
    return protected, payload, sig_structure


def cose_sign1(protected: bytes, payload: bytes, signature: bytes) -> bytes:
    """Untagged COSE_Sign1: [protected, {}, payload, signature]."""
    return cbor2.dumps([protected, {}, payload, signature])
