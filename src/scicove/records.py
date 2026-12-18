"""Work records: what each signer signs to say "I am an author of this file".

sciencecove-record: 1
orcid: <signer's ORCID>
content-sha256: <sha256 hex>
in-reply-to-sha256: <sha256 hex>    (optional: the file a review, comment or response replies to)
<name>: <value>                     (optional hints, in any order, none repeated)

Hints are what the signer says about the work, e.g. its DOI. They never change what the
signature proves, so a verifier shows the ones it knows, lists the ones it doesn't, and fails
on neither. Anything that would change the meaning needs a new record version instead.
"""

import hashlib
import re
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from urllib.parse import unquote, unquote_to_bytes

from scicove.errors import ScienceCoveError
from scicove.orcid import InvalidOrcidError, parse_orcid


class InvalidRecordError(ScienceCoveError, ValueError):
    """Not a valid work record."""


class NewerRecordError(InvalidRecordError):
    """A record of a newer version than this code reads: unreadable here, not invalid."""


@dataclass(frozen=True)
class HintValue:
    """What a known hint's value must be."""

    kind: str  # what the value is, for messages: "isn't a valid DOI"
    accepts: Callable[[str], bool]


# A DOI as records write it. ASCII letters are lowercase (DOIs ignore their case, DOI Handbook
# 4.3.4), and other printable ASCII is as it is, except three things, percent-encoded with
# lowercase hex: a "%" as %25, a space as %20, and each byte of a non-ASCII character's UTF-8,
# so "á" is %c3%a1. Nothing else is encoded, so each DOI has one form.
_DOI = re.compile(r"10\.[0-9]+(?:\.[0-9]+)*/(?:[!-$&-@\[-~]|%25|%20|%[89a-f][0-9a-f])+")


def _is_doi(value: str) -> bool:
    if _DOI.fullmatch(value) is None:
        return False
    try:
        unquote_to_bytes(value).decode()  # the non-ASCII bytes must be valid UTF-8
    except UnicodeDecodeError:
        return False
    return True


DOI = HintValue("DOI", _is_doi)

CONTENT_DOI = "content-doi"  # the DOI of the work this file is a version of
IN_REPLY_TO_DOI = "in-reply-to-doi"  # the DOI of the work this replies to
# Each known hint and what its value must be. A value it doesn't accept is shown as malformed,
# never trusted; unknown hints can't be judged, so they never are.
KNOWN_HINTS: Mapping[str, HintValue] = MappingProxyType({CONTENT_DOI: DOI, IN_REPLY_TO_DOI: DOI})

# The core fields' names, which a hint can't take.
_CORE = (b"sciencecove-record", b"orcid", b"content-sha256", b"in-reply-to-sha256")


@dataclass(frozen=True)
class Record:
    orcid: str  # the signer
    content_sha256: str
    in_reply_to_sha256: str | None = None  # SHA-256 of the file this replies to
    hints: tuple[tuple[str, str], ...] = ()  # (name, value), in the record's order

    def hint(self, name: str) -> str | None:
        return dict(self.hints).get(name)


_RECORD = re.compile(
    rb"sciencecove-record: 1\n"
    rb"orcid: ([0-9X-]+)\n"
    rb"content-sha256: ([0-9a-f]{64})\n"
    rb"(?:in-reply-to-sha256: ([0-9a-f]{64})\n)?"
    rb"((?:.*\n)*)"  # hints: each line is checked by _HINT
)
# A hint line: a lowercase name, and a value of printable ASCII with no space at either end.
_HINT = re.compile(rb"([a-z0-9]+(?:-[a-z0-9]+)*): ([!-~](?:[ -~]*[!-~])?)")
_VERSION = re.compile(rb"sciencecove-record: ([1-9][0-9]*)\n")  # 01 is malformed, not newer
# What may come before a DOI as people write it: a doi.org link (with or without https://,
# dx. or www.), or "doi:", as in "DOI: 10.1234/abc" on a paper.
_DOI_LINK = re.compile(r"(?:https?://)?(?:dx\.|www\.)?doi\.org/", re.IGNORECASE)
_DOI_LABEL = re.compile(r"doi:\s*", re.IGNORECASE)
_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")


def make_record(record: Record) -> bytes:
    """The record's exact bytes. Raises InvalidRecordError if it would be invalid."""
    text = (
        f"sciencecove-record: 1\norcid: {record.orcid}\ncontent-sha256: {record.content_sha256}\n"
    )
    if record.in_reply_to_sha256 is not None:
        text += f"in-reply-to-sha256: {record.in_reply_to_sha256}\n"
    text += "".join(f"{name}: {value}\n" for name, value in record.hints)
    try:
        data = text.encode("ascii")
    except UnicodeEncodeError:
        raise InvalidRecordError(f"invalid record {record}: not ASCII") from None
    try:
        parsed = parse_record(data)
    except InvalidRecordError as e:
        raise InvalidRecordError(f"invalid record {record}: {e}") from None
    if parsed != record:
        raise InvalidRecordError(f"invalid record {record}: a field contains a line break")
    return data


def parse_record(data: bytes) -> Record:
    """Read a record strictly: exact fields in order, ASCII, LF line endings. Unknown hints
    are kept, in any order; a malformed, misplaced or repeated one makes the record invalid."""
    if b"\r" in data:
        raise InvalidRecordError("record has Windows line endings (CRLF); it must use LF only")
    version = _VERSION.match(data)
    if version and version[1] != b"1":
        raise NewerRecordError(
            f"it's a version {version[1].decode()} record; this verifier reads version 1, and "
            "a newer one may read it"
        )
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
    first = 4 if in_reply_to_sha256 else 3  # the hints' first line, counting from 0
    return Record(orcid, match[2].decode(), in_reply_to_sha256, _hints(match[4], first))


def _hints(data: bytes, first: int) -> tuple[tuple[str, str], ...]:
    """The hint lines, ``data``, which start on line ``first`` (from 0) of the record."""
    hints: list[tuple[str, str]] = []
    for number, line in enumerate(data.split(b"\n")[:-1], start=first + 1):
        hint = _HINT.fullmatch(line)
        if hint is None:
            raise InvalidRecordError(f"line {number} isn't a well-formed hint")
        name, value = hint[1], hint[2]
        if name in _CORE:
            raise InvalidRecordError(f"{name.decode()} is malformed, repeated or out of place")
        if any(name.decode() == seen for seen, _ in hints):
            raise InvalidRecordError(f"hint {name.decode()} is repeated")
        hints.append((name.decode(), value.decode()))
    return tuple(hints)


def parse_doi(text: str) -> str:
    """A DOI as records write it (see _DOI), from a bare DOI, "doi:10.…" or "DOI: 10.…", or a
    doi.org link."""
    doi = text.strip()
    link = _DOI_LINK.match(doi)
    prefix = link or _DOI_LABEL.match(doi)
    if prefix:
        doi = doi[prefix.end() :]
    if any(c.isspace() for c in doi):  # far more often a typo than a DOI's own space
        raise InvalidRecordError(
            f"{text!r} isn't a DOI: it has a space. If the DOI really has one, give its doi.org "
            "link, with the space as %20"
        )
    if not doi.isascii():
        # Typed out, a DOI can be ambiguous: a hyphen and a dash look alike, and "é" can be
        # written two ways (DOI Handbook 4.4.1). A link's encoded bytes are exact (4.5).
        others = ", ".join(f"U+{ord(c):04X}" for c in dict.fromkeys(doi) if not c.isascii())
        raise InvalidRecordError(
            f"{text!r} has characters outside ASCII ({others}), which can look like others, "
            "such as a dash for a hyphen. Give its doi.org link instead, with them "
            "percent-encoded"
        )
    if link:
        # A link percent-encodes its DOI (DOI Handbook 4.7): 10.1000/456%23789 is 10.1000/456#789.
        try:
            doi = unquote(doi, errors="strict")
        except UnicodeDecodeError:
            raise InvalidRecordError(
                f"{text!r} isn't a DOI link: it encodes invalid UTF-8"
            ) from None
    elif escape := _ESCAPE.search(doi):
        # Outside a link, %23 could be the DOI's own three characters or an encoded "#": the
        # Handbook's doi: form is encoded in one place (4.4.2) and not in another (4.4.1).
        raise InvalidRecordError(
            f"{text!r} is unclear: {escape[0]} could be part of the DOI or an encoded "
            "character. Give its doi.org link, where it's an encoded character, and %25 is a %"
        )
    # A DOI is made of characters that print (DOI Handbook 4.3.1): no controls, and nothing
    # invisible, such as the marks that reverse text direction.
    hidden = [c for c in doi if unicodedata.category(c)[0] == "C" or c in "\u2028\u2029"]
    if hidden:
        names = ", ".join(f"U+{ord(c):04X}" for c in dict.fromkeys(hidden))
        raise InvalidRecordError(
            f"{text!r} isn't a DOI: it has characters that don't print ({names})"
        )
    encoded = "".join(_encode(c) for c in doi)
    if not _is_doi(encoded):
        raise InvalidRecordError(f"{text!r} isn't a DOI: it should look like 10.5281/zenodo.123")
    return encoded


def _encode(c: str) -> str:
    """One character of a DOI, as records write it (see _DOI)."""
    if c == "%":
        return "%25"
    if c == " ":
        return "%20"
    if c.isascii():
        return c.lower()  # only A-Z change: Á and á are different DOIs
    return "".join(f"%{byte:02x}" for byte in c.encode())


def file_sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()
