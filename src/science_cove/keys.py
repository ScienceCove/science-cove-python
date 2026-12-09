"""Signing keys: making them with ssh-keygen, and handling their fingerprints."""

import base64
import hashlib
import os
import shutil
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from science_cove.errors import ScienceCoveError

# Ed25519; Ed25519 on a security key such as a YubiKey; and post-quantum ML-DSA-44 combined
# with Ed25519 (both must verify; OpenSSH 10.6 or later).
KEY_TYPES = ("ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ssh-mldsa44-ed25519")
_LABELS = ("(ED25519)", "(ED25519-SK)", "(MLDSA44-ED25519)")  # the same, as ssh-keygen -l shows

# The same three, as ssh-keygen -t names them.
NewKeyType = Literal["ed25519", "ed25519-sk", "mldsa44-ed25519"]
PQ_NEEDS = "post-quantum keys need OpenSSH 10.6 or later"


class InvalidKeyError(ScienceCoveError, ValueError):
    """Not an OpenSSH key of a type Science Cove accepts (``KEY_TYPES``)."""


@dataclass(frozen=True)
class Key:
    """One key in a researcher's key history. Times are UTC, e.g. 2026-11-23T18:00:00Z."""

    public_key: str  # "ssh-ed25519 AAAA..."
    adopted: str
    replaced: str | None = None  # signatures count only if timestamped before this


def key_statement(orcid: str, key: str, adopted: str) -> bytes:
    """The statement linking the key with fingerprint ``key`` to ``orcid``,
    signed in ``key@sciencecove.org``."""
    return f"sciencecove-key: 1\norcid: {orcid}\nkey: {key}\nadopted: {adopted}\n".encode("ascii")


def read_public_key(path: Path) -> str:
    """The ``type base64`` part of a ``.pub`` file (comment is dropped)."""
    public_key = " ".join(path.read_text(encoding="utf-8").split()[:2])
    fingerprint(public_key)  # raises InvalidKeyError if unusable
    return public_key


def key_fingerprint(key: Path) -> str:
    """The fingerprint of a private key, security-key handle or public key file, from
    ``ssh-keygen -l`` as Git does."""
    result = subprocess.run([ssh_keygen(), "-l", "-f", str(key)], capture_output=True, text=True)
    lines = result.stdout.splitlines()  # one per key, e.g. "256 SHA256:... comment (ED25519)"
    fields = lines[0].split() if len(lines) == 1 else []
    if result.returncode != 0 or len(fields) < 3:
        detail = result.stderr.strip() or "expected exactly one key"
        raise InvalidKeyError(f"couldn't read the key {key}: {detail}")
    if fields[-1] not in _LABELS:
        raise InvalidKeyError(
            f"{key} is a {fields[-1].strip('()')} key; expected one of {', '.join(KEY_TYPES)}"
        )
    return fields[1]


def find_keys(directory: Path) -> list[tuple[Path, str]]:
    """Usable keys in ``directory``: (private key or handle, public key), for each
    ``.pub`` file of an accepted type that has its private half next to it."""
    found: list[tuple[Path, str]] = []
    for pub in sorted(directory.glob("*.pub")):
        try:
            public_key = read_public_key(pub)
        except (OSError, ValueError):
            continue
        if pub.with_suffix("").is_file():
            found.append((pub.with_suffix(""), public_key))
    return found


def fingerprint(public_key: str) -> str:
    """The ``SHA256:...`` fingerprint of an OpenSSH public key line, as ``ssh-keygen -l`` shows,
    but using Python."""
    fields = public_key.split()
    if len(fields) < 2 or fields[0] not in KEY_TYPES:
        raise InvalidKeyError(f"expected one of {', '.join(KEY_TYPES)} public keys")
    try:
        blob = base64.b64decode(fields[1], validate=True)
        (length,) = struct.unpack(">I", blob[:4])
    except (ValueError, struct.error):
        raise InvalidKeyError("public key is not valid base64") from None
    if blob[4 : 4 + length] != fields[0].encode():
        raise InvalidKeyError("public key type doesn't match its contents")
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode()
    return "SHA256:" + digest.rstrip("=")


def ssh_keygen() -> str:
    """The ssh-keygen to run: ``COVE_SSH_KEYGEN`` if set, else the first on PATH."""
    path = os.environ.get("COVE_SSH_KEYGEN") or shutil.which("ssh-keygen")
    if path is None:
        raise ScienceCoveError("ssh-keygen not found; install OpenSSH or set COVE_SSH_KEYGEN")
    return path


def generate_key(
    path: Path, key_type: NewKeyType = "ed25519", *, empty_passphrase: bool = False
) -> None:
    """Make a new key at ``path`` and ``path.pub``. Never overwrites a key.

    For ``ed25519-sk``, the secret stays on the security key (e.g. a YubiKey) and
    ``path`` is only a handle to it; ssh-keygen asks the user to touch the device.
    Unless ``empty_passphrase``, ssh-keygen asks for a passphrase on the terminal.
    """
    for existing in (path, path.with_name(path.name + ".pub")):
        if existing.exists():
            raise ScienceCoveError(f"{existing} already exists")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    command = [ssh_keygen(), "-t", key_type, "-C", "science-cove", "-f", str(path)]
    if key_type != "ed25519-sk":
        command.append("-q")  # not for security keys: it hides "touch your authenticator"
    if empty_passphrase:
        command += ["-N", ""]
    if subprocess.run(command).returncode != 0:
        hint = f" ({PQ_NEEDS})" if key_type == "mldsa44-ed25519" else ""
        raise ScienceCoveError(f"ssh-keygen failed to make a key{hint}")
