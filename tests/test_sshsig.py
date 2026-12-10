"""sshsig.verify must agree with ssh-keygen -Y verify (signing.verify), except where it's
deliberately stricter: those cases are marked ``python=False, ssh_keygen=True``."""

import base64
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from scicove import signing, sshsig
from scicove.errors import ScienceCoveError
from scicove.keys import InvalidKeyError, generate_key, read_public_key, ssh_keygen

VECTORS = Path(__file__).parent / "vectors"
DATA = b"hello science cove\n"
WORK = "work@sciencecove.org"


@dataclass(frozen=True)
class Blob:
    """The fields of an SSHSIG signature, to tamper with one at a time."""

    key: bytes
    namespace: bytes
    reserved: bytes
    hash: bytes
    raw: bytes  # the signature itself, in SSH signature encoding
    version: int = 1
    trailing: bytes = b""

    @classmethod
    def read(cls, armored: bytes) -> "Blob":
        data = base64.b64decode(b"".join(armored.splitlines()[1:-1]))
        assert data[:6] == b"SSHSIG"
        version, rest = int.from_bytes(data[6:10]), data[10:]
        fields: list[bytes] = []
        for _ in range(5):
            size = int.from_bytes(rest[:4])
            fields.append(rest[4 : 4 + size])
            rest = rest[4 + size :]
        return cls(*fields, version=version)

    def armor(self) -> bytes:
        fields = (self.key, self.namespace, self.reserved, self.hash, self.raw)
        data = b"SSHSIG" + self.version.to_bytes(4) + b"".join(_string(f) for f in fields)
        text = base64.b64encode(data + self.trailing)
        lines = b"".join(text[i : i + 70] + b"\n" for i in range(0, len(text), 70))
        return b"-----BEGIN SSH SIGNATURE-----\n" + lines + b"-----END SSH SIGNATURE-----\n"


def _string(data: bytes) -> bytes:
    return len(data).to_bytes(4) + data


def _flip(data: bytes, index: int) -> bytes:
    return data[:index] + bytes([data[index] ^ 1]) + data[index + 1 :]


@dataclass(frozen=True)
class Case:
    name: str
    signature: bytes
    public_key: str
    namespace: str = WORK
    data: bytes = DATA
    python: bool = False
    ssh_keygen: bool = False


def cases(name: str, namespace: str, other_key: str) -> list[Case]:
    """A real signature of DATA, then each way of tampering with it."""
    signature = (VECTORS / f"{name}.sig").read_bytes()
    public_key = signing.signature_public_key(signature)
    blob = Blob.read(signature)

    def case(label: str, armored: bytes, data: bytes = DATA, *, ssh_keygen: bool = False) -> Case:
        return Case(f"{name}: {label}", armored, public_key, namespace, data, ssh_keygen=ssh_keygen)

    return [
        Case(f"{name}: valid", signature, public_key, namespace, python=True, ssh_keygen=True),
        case("data changed", signature, DATA + b"!"),
        Case(f"{name}: other namespace", signature, public_key, "x@sciencecove.org"),
        Case(f"{name}: someone else's key", signature, other_key, namespace),
        case("last byte flipped", replace(blob, raw=_flip(blob.raw, -1)).armor()),
        case("hash field says sha256", replace(blob, hash=b"sha256").armor()),
        case("version 2", replace(blob, version=2).armor()),
        case("trailing data", replace(blob, trailing=b"\0").armor()),
        # Ignored by both, as PROTOCOL.sshsig says: it isn't part of what's signed.
        Case(
            f"{name}: reserved field used",
            replace(blob, reserved=b"x").armor(),
            public_key,
            namespace,
            python=True,
            ssh_keygen=True,
        ),
        # Deliberately stricter than ssh-keygen, which accepts this.
        case("version 0", replace(blob, version=0).armor(), ssh_keygen=True),
    ]


ED25519 = signing.signature_public_key((VECTORS / "ed25519.sig").read_bytes())
YUBIKEY_BLOB = Blob.read((VECTORS / "ed25519-sk.sig").read_bytes())
HYBRID_BLOB = Blob.read((VECTORS / "mldsa44-ed25519.sig").read_bytes())
HYBRID = read_public_key(VECTORS / "mldsa44-ed25519.pub")
YUBIKEY = signing.signature_public_key((VECTORS / "ed25519-sk.sig").read_bytes())
CASES = [
    *cases("ed25519", WORK, YUBIKEY),
    *cases("ed25519-sk", "paper@sciencecove.org", ED25519),
    *cases("mldsa44-ed25519", WORK, ED25519),
    # The touch flag and counter are signed, so changing them breaks the signature.
    Case(
        "ed25519-sk: touch flag cleared",
        replace(YUBIKEY_BLOB, raw=_flip(YUBIKEY_BLOB.raw, -5)).armor(),
        YUBIKEY,
        namespace="paper@sciencecove.org",
    ),
    Case(
        "ed25519-sk: counter changed",
        replace(YUBIKEY_BLOB, raw=_flip(YUBIKEY_BLOB.raw, -1)).armor(),
        YUBIKEY,
        namespace="paper@sciencecove.org",
    ),
    # Both halves of the hybrid must verify. Its raw signature ends with ML-DSA then Ed25519.
    Case(
        "mldsa44-ed25519: ML-DSA half changed",
        replace(HYBRID_BLOB, raw=_flip(HYBRID_BLOB.raw, 100)).armor(),
        HYBRID,
    ),
    Case(
        "mldsa44-ed25519: Ed25519 half changed",
        replace(HYBRID_BLOB, raw=_flip(HYBRID_BLOB.raw, -10)).armor(),
        HYBRID,
    ),
    Case("not a signature", b"hello", ED25519),
    Case("empty", b"", ED25519),
]


@pytest.mark.parametrize("case", CASES, ids=[case.name for case in CASES])
def test_agrees_with_ssh_keygen(case: Case, request: pytest.FixtureRequest) -> None:
    assert sshsig.verify(case.data, case.signature, case.namespace, case.public_key) is case.python
    if case.public_key.startswith("ssh-mldsa"):
        request.getfixturevalue("post_quantum")  # skips unless ssh-keygen can check it
    assert signing.verify(case.data, case.signature, case.namespace, case.public_key) is (
        case.ssh_keygen
    )


def test_sha256_signatures_are_refused(tmp_path: Path) -> None:
    """ssh-keygen can make and accept them; the spec allows only sha512."""
    generate_key(tmp_path / "k", empty_passphrase=True)
    (tmp_path / "data").write_bytes(DATA)
    command = [ssh_keygen(), "-q", "-Y", "sign", "-n", WORK, "-O", "hashalg=sha256"]
    subprocess.run([*command, "-f", tmp_path / "k", tmp_path / "data"], check=True)
    signature = (tmp_path / "data.sig").read_bytes()
    public_key = read_public_key(tmp_path / "k.pub")
    assert signing.verify(DATA, signature, WORK, public_key)
    assert not sshsig.verify(DATA, signature, WORK, public_key)


def test_fresh_signatures(tmp_path: Path) -> None:
    generate_key(tmp_path / "k", empty_passphrase=True)
    signature = signing.sign(DATA, WORK, tmp_path / "k")
    assert sshsig.verify(DATA, signature, WORK, read_public_key(tmp_path / "k.pub"))


@pytest.mark.usefixtures("post_quantum")
def test_fresh_post_quantum_signatures(tmp_path: Path) -> None:
    generate_key(tmp_path / "k", "mldsa44-ed25519", empty_passphrase=True)
    for _ in range(3):  # ML-DSA signatures are randomized: each one differs
        signature = signing.sign(DATA, WORK, tmp_path / "k")
        assert sshsig.verify(DATA, signature, WORK, read_public_key(tmp_path / "k.pub"))


def test_rejects_other_key_types() -> None:
    with pytest.raises(InvalidKeyError):
        sshsig.verify(DATA, b"", WORK, "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ")


def _without_ml_dsa(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make cryptography act as it does without ML-DSA (as in Pyodide)."""
    from cryptography.exceptions import UnsupportedAlgorithm

    def unsupported(data: bytes) -> None:
        raise UnsupportedAlgorithm("ML-DSA-44 is not supported by this backend.")

    monkeypatch.setattr(sshsig.MLDSA44PublicKey, "from_public_bytes", unsupported)


def test_unsupported_ml_dsa_is_not_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without ML-DSA, say so rather than return False."""
    _without_ml_dsa(monkeypatch)
    signature = (VECTORS / "mldsa44-ed25519.sig").read_bytes()
    with pytest.raises(ScienceCoveError, match="can't check ML-DSA"):
        sshsig.verify(DATA, signature, WORK, HYBRID)


HYBRID_CASES = [case for case in CASES if case.public_key == HYBRID]


@pytest.mark.parametrize("case", HYBRID_CASES, ids=[case.name for case in HYBRID_CASES])
def test_without_ml_dsa_still_finds_invalid(case: Case, monkeypatch: pytest.MonkeyPatch) -> None:
    """Without ML-DSA, a hybrid signature is still invalid wherever the rest shows it (its
    Ed25519 half or its format), and "can't check" only where the ML-DSA half would decide."""
    _without_ml_dsa(monkeypatch)
    if case.python or case.name.endswith("ML-DSA half changed"):
        with pytest.raises(ScienceCoveError, match="can't check ML-DSA"):
            sshsig.verify(case.data, case.signature, case.namespace, case.public_key)
    else:
        assert sshsig.verify(case.data, case.signature, case.namespace, case.public_key) is False
