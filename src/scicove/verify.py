"""Checking one signer's .cove file for a work.

No network access: ``needs`` says what to fetch (the signer's ORCID bio and the Bitcoin
blocks the proof names), and the caller passes the results to ``verify``. The CLI fetches
with httpx, a web page with the browser. Each check carries its evidence as sentences,
so every front end can show the same detail.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from scicove import sshsig
from scicove.cove import Cove, InvalidCoveError, parse_cove, timestamped_data
from scicove.errors import ScienceCoveError
from scicove.keys import fingerprint
from scicove.orcid import UNREADABLE
from scicove.records import (
    KNOWN_HINTS,
    InvalidRecordError,
    NewerRecordError,
    Record,
    parse_record,
)
from scicove.signing import WORK_NAMESPACE, signature_public_key
from scicove.timestamps import (
    Block,
    TimestampError,
    bitcoin_blocks,
    confirmations,
    hash_matches,
    pending_calendars,
)

_UNCERTAINTY = timedelta(hours=2)  # how far a block's time may be from the real time


class Outcome(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    PENDING = "pending"
    UNCERTAIN = "uncertain"
    UNKNOWN = "couldn't check"
    SKIPPED = "not checked"  # an earlier check failed in a way that leaves nothing to check


class Result(StrEnum):
    VALID = "valid"
    INVALID = "invalid"
    PENDING = "pending"
    UNCERTAIN = "uncertain"
    UNKNOWN = "couldn't check"


@dataclass(frozen=True)
class Check:
    name: str  # "file", "signature", "key" or "timestamp"
    outcome: Outcome
    summary: str  # one line
    details: tuple[str, ...] = ()  # the evidence, one sentence each


@dataclass(frozen=True)
class Bio:
    """What the signer's ORCID record says."""

    keys: Mapping[str, str | None]  # key fingerprint -> replaced time (None while active)
    name: str | None = None  # the record's public name, as its owner typed it
    problem: str | None = None  # why it lists no keys, e.g. the record was deactivated


@dataclass(frozen=True)
class Needs:
    """What to fetch before calling ``verify``."""

    orcid: str | None  # whose bio to read
    blocks: tuple[int, ...]  # the Bitcoin blocks the proof names


@dataclass(frozen=True)
class Report:
    """The checks, and the facts they found for programs to use: ``record`` (the hashes),
    ``public_key`` (the signer's key, if the signature could be read) and ``block`` (the
    earliest Bitcoin block the proof leads to that checked out). A fact is present even
    if its check failed; ``result`` says whether it all holds."""

    orcid: str | None
    record: Record | None
    checks: tuple[Check, ...]
    public_key: str | None = None
    block: Block | None = None
    newer: bool = False  # the record is a newer version than this code reads

    @property
    def result(self) -> Result:
        outcomes = {check.outcome for check in self.checks}
        if Outcome.FAIL in outcomes:
            return Result.INVALID
        if outcomes & {Outcome.UNKNOWN, Outcome.SKIPPED}:
            return Result.UNKNOWN
        if Outcome.PENDING in outcomes:
            return Result.PENDING
        if Outcome.UNCERTAIN in outcomes:
            return Result.UNCERTAIN
        return Result.VALID


def needs(cove: bytes) -> Needs:
    """The bio and blocks ``verify`` needs for ``cove``; nothing if it can't be read."""
    try:
        parsed = parse_cove(cove)
        orcid = parse_record(parsed.statement).orcid
        blocks = tuple(bitcoin_blocks(parsed.proof)) if parsed.proof else ()
    except (InvalidCoveError, InvalidRecordError, TimestampError):
        return Needs(None, ())
    return Needs(orcid, blocks)


def verify(
    content_sha256: str, cove: bytes, bio: Bio | None, blocks: Mapping[int, Block | None]
) -> Report:
    """Check ``cove`` for the work whose SHA-256 is ``content_sha256``. ``bio`` is None if
    the signer's ORCID record couldn't be read; ``blocks`` maps each block in ``needs`` to
    the fetched block, or None if it couldn't be fetched."""
    try:
        parsed = parse_cove(cove)
        record = parse_record(parsed.statement)
    except NewerRecordError as e:  # not invalid: a newer verifier may read it
        unread = Check("file", Outcome.UNKNOWN, f"Couldn't read the record: {e}.")
        skipped = [Check(name, Outcome.SKIPPED, "Not checked.") for name in _LATER_CHECKS]
        return Report(None, None, (unread, *skipped), newer=True)
    except (InvalidCoveError, InvalidRecordError) as e:
        failed = Check("file", Outcome.FAIL, f"Not a valid .cove file for a work: {e}.")
        skipped = [Check(name, Outcome.SKIPPED, "Not checked.") for name in _LATER_CHECKS]
        return Report(None, None, (failed, *skipped))

    key_check, public_key = _signature(parsed)
    listed = _key(record.orcid, public_key, bio)
    replaced = bio.keys.get(fingerprint(public_key)) if bio and public_key else None
    stamp, block = _timestamp(parsed, blocks, replaced, known=listed.outcome == Outcome.PASS)
    checks = (_file(content_sha256, record), key_check, listed, stamp)
    return Report(record.orcid, record, checks, public_key, block)


_LATER_CHECKS = ("signature", "key", "timestamp")


def _file(content_sha256: str, record: Record) -> Check:
    details: tuple[str, ...] = ()
    if record.in_reply_to_sha256:
        details = (f"Replies to the file with SHA-256 {_short(record.in_reply_to_sha256)}",)
    details += tuple(_hint(name, value) for name, value in record.hints)
    if content_sha256 != record.content_sha256:
        summary = (
            f"The file (SHA-256 {_short(content_sha256)}) isn't the one signed "
            f"({_short(record.content_sha256)})."
        )
        return Check("file", Outcome.FAIL, summary, details)
    summary = f"The file matches the record (SHA-256 {_short(content_sha256)})."
    return Check("file", Outcome.PASS, summary, details)


def _hint(name: str, value: str) -> str:
    """A hint as the file check's evidence: what the signer says, never checked."""
    rule = KNOWN_HINTS.get(name)
    if rule is None:
        return f"Unrecognised hint {name}: {value} (ignored; a newer sci-cove may know it)."
    if not rule.accepts(value):
        return f"The signer gives {name} {value}, which isn't a valid {rule.kind} (ignored)."
    return f"The signer says {name}: {value} (not checked)."


def _signature(cove: Cove) -> tuple[Check, str | None]:
    """The signature check, and the signer's public key if it could be read."""
    try:
        public_key = signature_public_key(cove.signature)
    except ScienceCoveError as e:  # including a key type Science Cove doesn't accept
        return Check("signature", Outcome.FAIL, f"The signature can't be read: {e}."), None
    key_type = public_key.split()[0]
    details: tuple[str, ...] = ()
    if key_type.startswith("sk-"):
        details = ("Made on a security key, such as a YubiKey, which was touched.",)
    if key_type == "ssh-mldsa44-ed25519":
        details = ("Post-quantum: its ML-DSA-44 and Ed25519 parts both verify.",)
    try:
        valid = sshsig.verify(cove.statement, cove.signature, WORK_NAMESPACE, public_key)
    except ScienceCoveError as e:  # e.g. no ML-DSA in this environment
        summary = f"Couldn't check the signature: {e}."
        return Check("signature", Outcome.UNKNOWN, summary), public_key
    if not valid:
        summary = "The signature is invalid: the record was changed or signed with another key."
        return Check("signature", Outcome.FAIL, summary), public_key
    summary = f"Valid signature by {key_type} key {_short(fingerprint(public_key))}"
    return Check("signature", Outcome.PASS, summary, details), public_key


def _key(orcid: str, public_key: str | None, bio: Bio | None) -> Check:
    if public_key is None:
        return Check("key", Outcome.SKIPPED, "Not checked: the signature's key can't be read.")
    if bio is None:
        return Check("key", Outcome.UNKNOWN, f"Couldn't read the ORCID record of {orcid}.")
    who = signer(orcid, bio.name)
    if fingerprint(public_key) not in bio.keys:
        if bio.problem:
            return Check("key", Outcome.FAIL, f"Not listed: {bio.problem}.")
        return Check("key", Outcome.FAIL, f"Not listed in the ORCID bio of {who}.")
    replaced = bio.keys[fingerprint(public_key)]
    if replaced == UNREADABLE:
        summary = (
            f"The ORCID bio of {who} also mentions this key outside a well-formed key line, "
            "so whether and when it was replaced can't be read."
        )
        return Check("key", Outcome.UNKNOWN, summary)
    state = f"replaced {replaced}" if replaced else "active"
    return Check("key", Outcome.PASS, f"Listed as {state} in the ORCID bio of {who}.")


def _timestamp(
    cove: Cove, blocks: Mapping[int, Block | None], replaced: str | None, *, known: bool
) -> tuple[Check, Block | None]:
    """The check, and the earliest block that checked out. ``known``: whether ``replaced``
    came from the bio (else the key's period is unknown)."""
    if cove.proof is None:
        return Check("timestamp", Outcome.PENDING, "Not timestamped yet."), None
    try:
        if not hash_matches(cove.proof, timestamped_data(cove)):
            summary = "The timestamp proof is for something else, not this record and signature."
            return Check("timestamp", Outcome.FAIL, summary), None
        calendars = pending_calendars(cove.proof)
        found = confirmations(cove.proof, blocks)
    except TimestampError as e:
        return Check("timestamp", Outcome.FAIL, f"The timestamp proof is invalid: {e}."), None

    if not found:
        summary = "Pending. Not confirmed yet, usually takes a few hours."
        details = (f"Waiting on calendars: {', '.join(calendars)}.",) if calendars else ()
        return Check("timestamp", Outcome.PENDING, summary, details), None
    details = tuple(
        f"Block {c.height} via {', '.join(c.calendars) or 'an unnamed calendar'}"
        + (f"; header from {' and '.join(c.block.sources)}." if c.block else ": not fetched.")
        for c in found
    )
    checked = [c.block for c in found if c.block is not None]
    if not checked:
        summary = "Couldn't check the timestamp: its confirmation couldn't be fetched."
        return Check("timestamp", Outcome.UNKNOWN, summary, details), None

    first = min(checked, key=lambda block: block.time)
    when = f"Timestamped at {_time(first.time)} (± 2 h)"
    if not known:
        return Check("timestamp", Outcome.PASS, f"{when}.", details), first
    if replaced is None:
        return Check(
            "timestamp", Outcome.PASS, f"{when}, while the key was active.", details
        ), first
    try:
        end = datetime.strptime(replaced, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        summary = f"Couldn't compare with the key's replaced time {replaced!r}."
        return Check("timestamp", Outcome.UNKNOWN, summary, details), first
    if first.time < end - _UNCERTAINTY:
        summary = f"{when}, before the key was replaced at {_time(end)}."
        return Check("timestamp", Outcome.PASS, summary, details), first
    if any(c.block is None and c.height < first.height for c in found):
        # An earlier block, not fetched, might show it was stamped in time.
        summary = f"{when}; an earlier block couldn't be fetched to compare with {_time(end)}."
        return Check("timestamp", Outcome.UNKNOWN, summary, details), first
    if first.time > end + _UNCERTAINTY:
        summary = f"{when}, after the key was replaced at {_time(end)}: it doesn't count."
        return Check("timestamp", Outcome.FAIL, summary, details), first
    summary = f"{when}, within 2 hours of the key's replacement at {_time(end)}: too close to tell."
    return Check("timestamp", Outcome.UNCERTAIN, summary, details), first


# Characters that look like a double quote, so a name can't seem to close its quotes early.
_LOOKALIKE_QUOTES = str.maketrans(
    dict.fromkeys("\u201c\u201d\u201e\u201f\u2033\u02dd\u05f4\uff02", '"')
)
_MAX_NAME = 100  # characters; a longer name could push the iD out of view


def signer(orcid: str, name: str | None) -> str:
    """An ORCID iD with its record's name: the iD first, as it's the identity; the name
    quoted, as anyone can type anything there, e.g. someone else's name and iD. Quotes in
    the name (and lookalikes) are escaped, so it can't seem to end early, as in
    `0000-0002-1825-0097 "Ada\\" and 0000-0001-5000-0007 \\"Grace"`."""
    if not name:
        return orcid
    if len(name) > _MAX_NAME:
        name = name[:_MAX_NAME] + "…"
    quoted = name.translate(_LOOKALIKE_QUOTES).replace("\\", "\\\\").replace('"', '\\"')
    return f'{orcid} "{quoted}"'


def _short(value: str) -> str:
    """A hash or fingerprint's first 12 characters, enough to recognise it."""
    return value.removeprefix("SHA256:")[:12] + "…"


def _time(moment: datetime) -> str:
    return f"{moment:%Y-%m-%d %H:%M} UTC"
