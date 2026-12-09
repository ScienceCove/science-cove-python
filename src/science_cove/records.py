"""Work records: what each signer signs to say "I am an author of this file".

sciencecove-record: 1
orcid: <signer's ORCID>
content-sha256: <sha256 hex>
in-reply-to-sha256: <sha256 hex>    (optional: the file a review, comment or response replies to)
"""

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from science_cove.errors import ScienceCoveError
from science_cove.orcid import InvalidOrcidError, parse_orcid


class InvalidRecordError(ScienceCoveError, ValueError):
    """Not a valid work record."""


@dataclass(frozen=True)
class Record:
    orcid: str  # the signer
    content_sha256: str
    in_reply_to_sha256: str | None = None  # SHA-256 of the file this replies to


_RECORD = re.compile(
    rb"sciencecove-record: 1\n"
    rb"orcid: ([0-9X-]+)\n"
    rb"content-sha256: ([0-9a-f]{64})\n"
    rb"(?:in-reply-to-sha256: ([0-9a-f]{64})\n)?"
)


def make_record(record: Record) -> bytes:
    """The record's exact bytes. Raises InvalidRecordError if it would be invalid."""
    text = (
        f"sciencecove-record: 1\norcid: {record.orcid}\ncontent-sha256: {record.content_sha256}\n"
    )
    if record.in_reply_to_sha256 is not None:
        text += f"in-reply-to-sha256: {record.in_reply_to_sha256}\n"
    data = text.encode("ascii", "replace")  # non-ASCII becomes "?", which no field allows
    try:
        parsed = parse_record(data)
    except InvalidRecordError as e:
        raise InvalidRecordError(f"invalid record {record}: {e}") from None
    if parsed != record:
        raise InvalidRecordError(f"invalid record {record}: a field contains a line break")
    return data


def parse_record(data: bytes) -> Record:
    """Read a record strictly: exact fields in order, ASCII, LF line endings."""
    if b"\r" in data:
        raise InvalidRecordError("record has Windows line endings (CRLF); it must use LF only")
    match = _RECORD.fullmatch(data)
    if match is None:
        raise InvalidRecordError("not a Science Cove work record (version 1)")
    orcid = match[1].decode()
    try:
        canonical = parse_orcid(orcid) == orcid
    except InvalidOrcidError:
        canonical = False
    if not canonical:
        raise InvalidRecordError(f"record's orcid {orcid!r} isn't a valid ORCID iD")
    in_reply_to_sha256 = match[3].decode() if match[3] else None
    return Record(orcid, match[2].decode(), in_reply_to_sha256)


def file_sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()
