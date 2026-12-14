""".cove files: a signed statement, its SSH signature and, once stamped, its timestamp proof.

<statement: a work record or key statement>
-----BEGIN SSH SIGNATURE-----
<base64>
-----END SSH SIGNATURE-----
-----BEGIN OPENTIMESTAMPS PROOF-----    (absent until stamped)
<base64>
-----END OPENTIMESTAMPS PROOF-----

ASCII, LF only, no blank lines, final LF; base64 with padding, 70 characters a line, as
ssh-keygen writes signatures. The signature covers everything before its BEGIN line, and the
proof stamps everything before its own.
"""

import base64
import re
from dataclasses import dataclass

from scicove.errors import ScienceCoveError

_SIGNATURE = b"SSH SIGNATURE"
_PROOF = b"OPENTIMESTAMPS PROOF"
_WIDTH = 70
# FILE.<ORCID>.cove: the .cove file an ORCID iD's holder made for a work named FILE.
COVE_NAME = re.compile(r"(?P<work>.+)\.(?P<orcid>[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{3}[0-9X])\.cove")


class InvalidCoveError(ScienceCoveError, ValueError):
    """Not a valid .cove file."""


def cove_name(work_name: str, orcid: str) -> str:
    """The name of the .cove file ``orcid``'s holder makes for a work named ``work_name``."""
    return f"{work_name}.{orcid}.cove"


@dataclass(frozen=True)
class Cove:
    statement: bytes  # exactly as signed
    signature: bytes  # armored, as ssh-keygen writes it
    proof: bytes | None = None  # an OpenTimestamps proof (.ots bytes); None until stamped


def _block(label: bytes) -> bytes:
    return rb"(-----BEGIN %s-----\n(?:[A-Za-z0-9+/=]+\n)+-----END %s-----\n)" % (label, label)


_COVE = re.compile(
    rb"((?:(?!-----)[\x20-\x7e]+\n)+)"  # statement: printable ASCII lines
    + _block(_SIGNATURE)
    + _block(_PROOF)
    + b"?"
)


def make_cove(cove: Cove) -> bytes:
    """The file's exact bytes. Raises InvalidCoveError if it would be invalid."""
    data = cove.statement + cove.signature
    if cove.proof is not None:
        data += _armor(_PROOF, cove.proof)
    try:
        parsed = parse_cove(data)
    except InvalidCoveError as e:
        raise InvalidCoveError(f"invalid .cove file: {e}") from None
    if parsed != cove:  # e.g. the statement contained a signature block
        raise InvalidCoveError("invalid .cove file: its parts don't separate cleanly")
    return data


def parse_cove(data: bytes) -> Cove:
    """Read a .cove file strictly, in exactly the layout ``make_cove`` writes, except that
    Windows line endings (CRLF), e.g. from Git on Windows, are read as LF, as ssh-keygen
    reads signatures: what was signed and stamped had LF. And a UTF-8 byte-order mark at
    the start, e.g. from saving it in some Windows editors, is ignored: it wasn't signed."""
    data = data.removeprefix(b"\xef\xbb\xbf").replace(b"\r\n", b"\n")
    if b"\r" in data:
        raise InvalidCoveError("file has a carriage return (CR) that isn't part of a line ending")
    match = _COVE.fullmatch(data)
    if match is None:
        raise InvalidCoveError("not a Science Cove .cove file")
    statement, signature, proof = match[1], match[2], match[3]
    if not _dearmor(_SIGNATURE, signature).startswith(b"SSHSIG"):
        raise InvalidCoveError("the signature block isn't an SSH signature")
    return Cove(statement, signature, _dearmor(_PROOF, proof) if proof else None)


def timestamped_data(cove: Cove) -> bytes:
    """What the proof stamps: the file before its proof, i.e. the statement and signature."""
    return cove.statement + cove.signature


def _armor(label: bytes, data: bytes) -> bytes:
    text = base64.b64encode(data)
    lines = [text[i : i + _WIDTH] for i in range(0, len(text), _WIDTH)]
    return b"\n".join([b"-----BEGIN %s-----" % label, *lines, b"-----END %s-----\n" % label])


def _dearmor(label: bytes, block: bytes) -> bytes:
    """The data in an armored block, which must be exactly as ``_armor`` writes it."""
    body = b"".join(block.splitlines()[1:-1])
    try:
        data = base64.b64decode(body, validate=True)
    except ValueError:
        data = None
    if not data or _armor(label, data) != block:
        name = label.decode().lower()
        raise InvalidCoveError(f"the {name} isn't base64 with padding, 70 characters a line")
    return data
