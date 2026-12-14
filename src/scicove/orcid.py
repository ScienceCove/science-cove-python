"""ORCID iDs, public profiles, and the key list researchers put in their ORCID biography."""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from typing import Any, cast

import httpx

from scicove.errors import ScienceCoveError
from scicove.keys import Key, fingerprint


class InvalidOrcidError(ScienceCoveError, ValueError):
    """Not a usable ORCID iD: malformed, a wrong check digit, or no usable record
    (none, merged into another, or deactivated). A locked record is OrcidLockedError, a
    kind of OrcidUnreachableError, as ORCID usually lifts its locks."""


class OrcidUnreachableError(ScienceCoveError):
    """ORCID couldn't be reached, or replied with an error."""


class OrcidLockedError(OrcidUnreachableError):
    """ORCID has locked the record, usually for a while: it can't be read or edited."""


@dataclass(frozen=True)
class Profile:
    """The public name and current employers on an ORCID record."""

    name: str | None  # None if not public
    employers: tuple[str, ...]  # current: no end date, or one still ahead


_API = "https://pub.orcid.org/v3.0"
_ORCID = re.compile(r"(?:https://orcid\.org/)?([0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{3}[0-9Xx])")


def parse_orcid(text: str) -> str:
    """Return the bare iD (``0000-0002-1825-0097``) from an iD or an orcid.org URL."""
    match = _ORCID.fullmatch(text.strip())
    if match is None:
        raise InvalidOrcidError(f"not an ORCID iD: {text!r} (expected 0000-0000-0000-0000)")
    orcid = match.group(1).upper()  # ORCID writes the check digit X in uppercase
    if _check_digit(orcid.replace("-", "")[:15]) != orcid[-1]:
        raise InvalidOrcidError(f"ORCID iD {orcid} has the wrong check digit (typo?)")
    return orcid


def _check_digit(base: str) -> str:
    """ISO 7064 MOD 11-2, as ORCID specifies."""
    total = 0
    for digit in base:
        total = (total + int(digit)) * 2
    result = (12 - total % 11) % 11
    return "X" if result == 10 else str(result)


def fetch_profile(orcid: str) -> Profile:
    """The public name and current employers on ``orcid``'s record, from ORCID's public API."""
    orcid = parse_orcid(orcid)  # never put unchecked text in the URL
    headers = {"Accept": "application/json"}
    with httpx.Client(base_url=_API, headers=headers, timeout=10) as http:
        return _profile(_get(http, orcid, "person"), _get(http, orcid, "employments"))


def fetch_person(orcid: str) -> tuple[str | None, dict[str, str | None]]:
    """The public name (None if not public) and the listed keys (see ``listed_keys``) on
    ``orcid``'s record, from one request: all that verifying needs."""
    orcid = parse_orcid(orcid)  # never put unchecked text in the URL
    with httpx.Client(base_url=_API, headers={"Accept": "application/json"}, timeout=10) as http:
        person = _get(http, orcid, "person")
    return _name(person), listed_keys(_dig(person, "biography", "content") or "")


def _name(person: Any) -> str | None:
    """The public name in the JSON of ORCID's ``/person``: the credit name if set."""
    given, family, credit = (
        _dig(person, "name", field, "value")
        for field in ("given-names", "family-name", "credit-name")
    )
    return credit or " ".join(filter(None, (given, family))) or None


def _profile(person: Any, employments: Any) -> Profile:
    """A Profile from the JSON of ORCID's ``/person`` and ``/employments``."""
    current: list[str] = []
    groups: list[Any] = _dig(employments, "affiliation-group") or []
    for group in groups:
        summaries: list[Any] = _dig(group, "summaries") or []
        for summary in summaries:
            employment = _dig(summary, "employment-summary")
            organization = _dig(employment, "organization", "name")
            if (
                organization
                and not _ended(_dig(employment, "end-date"))
                and organization not in current
            ):
                current.append(organization)
    return Profile(_name(person), tuple(current))


def _ended(end: Any) -> bool:
    """Whether an ORCID end date (a year, maybe with month and day) has passed."""
    if end is None:
        return False
    year, month, day = (_dig(end, part, "value") for part in ("year", "month", "day"))
    try:
        last_day = (int(year), int(month or 12), int(day or 31))  # missing: through its end
    except (TypeError, ValueError):
        return True  # unreadable: don't call it current
    today = date.today()
    return last_day < (today.year, today.month, today.day)


def _dig(data: Any, *keys: str) -> Any:
    """``data[key1][key2]...``, or None where a step is missing or null."""
    for key in keys:
        if not isinstance(data, dict):
            return None
        data = cast(dict[str, Any], data).get(key)
    return data


def _get(http: httpx.Client, orcid: str, section: str) -> Any:
    path = f"/{orcid}/{section}"
    try:
        response = http.get(path)
    except httpx.HTTPError as e:
        raise OrcidUnreachableError(f"couldn't reach ORCID ({e})") from e
    if response.status_code == 404:
        if _error_code(response) == 9041:  # the record has no public biography
            return {}
        raise InvalidOrcidError(f"there is no ORCID record for {orcid}")
    if response.status_code == 301:  # a merged ("deprecated") record points to its primary
        primary = _ORCID.search(response.headers.get("location", ""))
        into = f"into {primary.group(1)}; use that iD" if primary else "into another record"
        raise InvalidOrcidError(f"ORCID iD {orcid} was merged {into}")
    if response.status_code == 409:  # closed by its owner, or locked by ORCID
        code = _error_code(response)
        if code == 9018:  # ORCID's locks are usually administrative and lifted later
            raise OrcidLockedError(f"ORCID record {orcid} is locked by ORCID for now")
        state = "deactivated" if code == 9044 else "unavailable"
        raise InvalidOrcidError(f"ORCID record {orcid} is {state}")
    if response.status_code != 200:
        raise OrcidUnreachableError(f"ORCID replied {response.status_code} for {path}")
    try:
        return response.json()
    except ValueError as e:
        raise OrcidUnreachableError(f"ORCID sent an unreadable reply for {path}") from e


def _error_code(response: httpx.Response) -> Any:
    try:
        return _dig(response.json(), "error-code")
    except ValueError:
        return None


_TIME = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"  # nothing else is accepted
# A key line with all whitespace removed, as copying can change spaces anywhere in it: a
# no-break space from a word processor, or a line break where a terminal wrapped it, even
# inside the fingerprint or a time.
_BIO_KEY = re.compile(rf"(SHA256:[A-Za-z0-9+/]{{43}})adopted({_TIME}),(?:active|replaced({_TIME}))")
# Python's \s plus the byte-order mark, which JavaScript's \s includes: the website's
# verifier removes exactly the same characters, so the two always agree.
_WHITESPACE = re.compile(r"[\s\ufeff]+")


# What ``listed_keys`` gives a key the bio also mentions outside a well-formed key line,
# e.g. in a mistyped "replaced" line: never active, and its replaced time unknown. A fixed
# value, never text from the bio.
UNREADABLE = "unreadable"


def listed_keys(bio: str) -> dict[str, str | None]:
    """The keys in a bio's Science Cove key list: fingerprint -> replaced time (None if
    active, ``UNREADABLE`` if unclear). Other text in the bio is ignored, and so is
    whitespace. A key listed more than once, e.g. when a new list was pasted above an old
    one, gets its most restrictive entry: replaced beats active, and the earliest replaced
    time wins, so a replaced key never looks active.

    A key counts as active only if every mention of it is part of a well-formed key line.
    Any other mention, e.g. "replacd 2026-12-05…" or "revoked", makes it ``UNREADABLE``:
    a mistyped attempt to revoke a stolen key must not leave it active."""
    text = _WHITESPACE.sub("", bio)
    keys: dict[str, str | None] = {}
    lines: list[tuple[int, int]] = []  # where the well-formed key lines are in ``text``
    for match in _BIO_KEY.finditer(text):
        lines.append(match.span())
        key, replaced = match.group(1), match.group(3)
        before = keys.get(key, "")  # "": not listed yet; None: listed as active
        if before == "" or (replaced is not None and (before is None or replaced < before)):
            keys[key] = replaced
    for key in keys:
        body = key.removeprefix("SHA256:")  # so "sha256:<body> revoked" is caught too
        for mention in re.finditer(re.escape(body), text):
            if not any(start <= mention.start() < end for start, end in lines):
                keys[key] = UNREADABLE
    return keys


def fetch_listed_keys(orcid: str) -> dict[str, str | None]:
    """The keys listed in ``orcid``'s public ORCID biography (see ``listed_keys``), read
    exactly as verifiers read them."""
    return fetch_person(orcid)[1]


def gen_bio_key_text(keys: Sequence[Key]) -> str:
    """The text to paste into an ORCID biography. ``keys`` are newest first."""
    lines = ["Science Cove keys (newest first):"]
    for key in keys:
        status = f"replaced {key.replaced}" if key.replaced else "active"
        lines.append(f"{fingerprint(key.public_key)} adopted {key.adopted}, {status}")
    return "\n".join(lines) + "\n"
