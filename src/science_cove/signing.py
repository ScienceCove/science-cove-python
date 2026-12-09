"""SSHSIG signatures made and checked by ssh-keygen."""

import base64
import struct
import subprocess
import tempfile
from pathlib import Path

from science_cove.errors import ScienceCoveError
from science_cove.keys import PQ_NEEDS, InvalidKeyError, fingerprint, key_fingerprint, ssh_keygen

KEY_NAMESPACE = "key@sciencecove.org"
WORK_NAMESPACE = "work@sciencecove.org"


def sign(data: bytes, namespace: str, key: Path) -> bytes:
    """Sign ``data``. ssh-keygen may ask for a passphrase or a security-key touch."""
    with tempfile.TemporaryDirectory() as tmp:
        message = Path(tmp) / "message"
        message.write_bytes(data)
        # Sign a file, not stdin: ssh-keygen reads passphrases from a piped stdin.
        command = [ssh_keygen(), "-q", "-Y", "sign", "-n", namespace, "-f", str(key), message]
        if subprocess.run(command).returncode != 0:
            raise ScienceCoveError(f"couldn't sign with {key} (see the ssh-keygen error above)")
        return Path(tmp, "message.sig").read_bytes()


def signature_public_key(signature: bytes) -> str:
    """The signer's public key (``type base64``), read from an SSHSIG signature
    (PROTOCOL.sshsig in OpenSSH). Only accepted key types. Doesn't check the signature."""
    try:
        body = signature.decode("ascii").split("-----")[2]
        blob = base64.b64decode("".join(body.split()), validate=True)
        if not blob.startswith(b"SSHSIG"):
            raise ValueError("not SSHSIG")
        key = _string(blob, 10)  # after the magic and the version number
        key_type = _string(key, 0).decode("ascii")
        public_key = f"{key_type} {base64.b64encode(key).decode()}"
        fingerprint(public_key)  # an accepted type, and nothing else in the string
    except InvalidKeyError:
        raise
    except (ValueError, IndexError, struct.error):
        raise ScienceCoveError("not an SSH signature") from None
    return public_key


def _string(data: bytes, offset: int) -> bytes:
    """The length-prefixed SSH string at ``offset``."""
    (length,) = struct.unpack_from(">I", data, offset)
    if offset + 4 + length > len(data):
        raise ValueError("truncated")
    return data[offset + 4 : offset + 4 + length]


def verify(data: bytes, signature: bytes, namespace: str, public_key: str) -> bool:
    """True if ``signature`` is valid over ``data`` in ``namespace`` and made by ``public_key``.
    ssh-keygen doesn't check a security key's touch flag (sshsig.verify does). Raises
    ScienceCoveError if this ssh-keygen can't read the key, so can't tell."""
    fingerprint(public_key)  # raises InvalidKeyError unless an accepted key
    key_type, key_data = public_key.split()[:2]  # nothing else reaches allowed_signers
    with tempfile.TemporaryDirectory() as tmp:
        signers, sig = Path(tmp) / "allowed_signers", Path(tmp) / "sig"
        signers.write_text(f"signer {key_type} {key_data}\n", encoding="ascii")
        sig.write_bytes(signature)
        command = [ssh_keygen(), "-Y", "verify", "-f", signers, "-I", "signer"]
        command += ["-n", namespace, "-s", sig]
        if subprocess.run(command, input=data, capture_output=True).returncode == 0:
            return True
        # ssh-keygen fails the same way for a key type it doesn't know, e.g. a post-quantum
        # key before OpenSSH 10.6, so make sure it can read the key before saying "invalid".
        pub = Path(tmp) / "key.pub"
        pub.write_text(f"{key_type} {key_data}\n", encoding="ascii")
        try:
            key_fingerprint(pub)
        except InvalidKeyError:
            hint = f"; {PQ_NEEDS}" if key_type == "ssh-mldsa44-ed25519" else ""
            raise ScienceCoveError(f"{ssh_keygen()} can't read this {key_type} key{hint}") from None
        return False
