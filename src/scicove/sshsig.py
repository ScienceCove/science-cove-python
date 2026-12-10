"""SSH signatures (OpenSSH's SSHSIG format) checked in Python, without ssh-keygen.

Follows sshsig.c, ssh-ed25519.c, ssh-ed25519-sk.c and ssh-mldsa-eddsa.c in OpenSSH 10.6p2,
for the key types Science Cove accepts, but is stricter than ssh-keygen -Y verify:
- the hash must be sha512 (ssh-keygen also allows sha256);
- the version must be 1 (ssh-keygen also allows version 0);
- a security key's signature must say the key was touched (ssh-keygen doesn't check).
"""

import base64
import hashlib
import struct

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey

from scicove.errors import ScienceCoveError
from scicove.keys import fingerprint

_MAGIC = b"SSHSIG"
_HASH = b"sha512"
_USER_PRESENCE = 0x01  # a security key's flag: the key was touched
# The composite ML-DSA-44 and Ed25519 scheme (draft-ietf-lamps-pq-composite-sigs).
_COMPOSITE_PREFIX = b"CompositeAlgorithmSignatures2025"
_COMPOSITE_LABEL = b"COMPSIG-MLDSA44-Ed25519-SHA512"
_MLDSA44_PUBLIC_KEY, _MLDSA44_SIGNATURE = 1312, 2420


def verify(data: bytes, signature: bytes, namespace: str, public_key: str) -> bool:
    """True if ``signature`` (armored) is valid over ``data`` in ``namespace`` and made by
    ``public_key`` (``type base64``). Raises InvalidKeyError unless an accepted key type."""
    fingerprint(public_key)
    key_blob = base64.b64decode(public_key.split()[1])
    try:
        blob = _Reader(_dearmor(signature))
        if blob.take(len(_MAGIC)) != _MAGIC or blob.u32() != 1:
            return False
        signer, signed_namespace = blob.string(), blob.string()
        blob.string()  # reserved: not signed, and to be ignored, says PROTOCOL.sshsig
        if signer != key_blob or signed_namespace != namespace.encode() or blob.string() != _HASH:
            return False
        raw_signature = blob.string()
        blob.end()
        signed = _MAGIC + b"".join(
            _string(field)
            for field in (namespace.encode(), b"", _HASH, hashlib.sha512(data).digest())
        )
        return _verify_key(key_blob, raw_signature, signed)
    except (ValueError, InvalidSignature):  # malformed, or the wrong signature
        return False


def _verify_key(key_blob: bytes, signature: bytes, signed: bytes) -> bool:
    """Check ``signature`` (the SSH signature encoding) over ``signed``. Raises
    InvalidSignature or ValueError if it doesn't verify."""
    key, sig = _Reader(key_blob), _Reader(signature)
    key_type = key.string()
    if sig.string() != key_type:
        return False
    if key_type == b"ssh-ed25519":
        public, raw = key.string(), sig.string()
        message = signed
    elif key_type == b"sk-ssh-ed25519@openssh.com":
        public, application = key.string(), key.string()
        raw, flags, counter = sig.string(), sig.take(1), sig.u32()
        if not flags[0] & _USER_PRESENCE:
            return False
        hashed_application = hashlib.sha256(application).digest()
        message = hashed_application + flags + struct.pack(">I", counter)
        message += hashlib.sha256(signed).digest()
    elif key_type == b"ssh-mldsa44-ed25519":
        composite, raw = key.string(), sig.string()
        if len(composite) != _MLDSA44_PUBLIC_KEY + 32 or len(raw) != _MLDSA44_SIGNATURE + 64:
            return False
        message = _COMPOSITE_PREFIX + _COMPOSITE_LABEL + b"\x00"  # an empty context
        message += hashlib.sha512(signed).digest()
        key.end()
        sig.end()
        # Both halves must verify. Ed25519 first: if it fails, the signature is invalid even
        # where ML-DSA can't be checked (as in Pyodide, or a browser without it).
        ed25519 = Ed25519PublicKey.from_public_bytes(composite[_MLDSA44_PUBLIC_KEY:])
        ed25519.verify(raw[_MLDSA44_SIGNATURE:], message)
        _mldsa44_verify(composite[:_MLDSA44_PUBLIC_KEY], raw[:_MLDSA44_SIGNATURE], message)
        return True
    else:
        return False
    key.end()
    sig.end()
    if len(raw) != 64:
        return False
    Ed25519PublicKey.from_public_bytes(public).verify(raw, message)
    return True


def _mldsa44_verify(public: bytes, signature: bytes, message: bytes) -> None:
    try:
        key = MLDSA44PublicKey.from_public_bytes(public)
        key.verify(signature, message, context=_COMPOSITE_LABEL)
    except UnsupportedAlgorithm as e:
        raise ScienceCoveError(f"can't check ML-DSA signatures here ({e})") from e


def _dearmor(signature: bytes) -> bytes:
    """The SSHSIG blob in an armored signature."""
    parts = signature.decode("ascii").split("-----")
    if len(parts) != 5 or parts[0] or parts[1:4:2] != ["BEGIN SSH SIGNATURE", "END SSH SIGNATURE"]:
        raise ValueError("not an armored SSH signature")
    if parts[4].strip():
        raise ValueError("text after the signature")
    return base64.b64decode("".join(parts[2].split()), validate=True)


def _string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


class _Reader:
    """Reads SSH wire-format fields, raising ValueError if the data runs out."""

    def __init__(self, data: bytes) -> None:
        self._data, self._pos = data, 0

    def take(self, size: int) -> bytes:
        if self._pos + size > len(self._data):
            raise ValueError("truncated")
        self._pos += size
        return self._data[self._pos - size : self._pos]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def string(self) -> bytes:
        return self.take(self.u32())

    def end(self) -> None:
        if self._pos != len(self._data):
            raise ValueError("trailing data")
