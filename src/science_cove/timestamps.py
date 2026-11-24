# The opentimestamps library has no type hints, so pyright can't check its types here.
# pyright: reportMissingTypeStubs=false, reportUnknownMemberType=false
# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false
"""OpenTimestamps proofs (``.ots``), made with the ``opentimestamps`` library.

A new proof is pending: calendar servers promise to put it into Bitcoin, which usually
takes a few hours. Upgrading fetches the finished path to a Bitcoin block from them.
An upgraded proof shows the data existed by that block's time (±2 h); with several
blocks, the earliest counts.
"""

import hashlib
import os
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor

from opentimestamps.calendar import (
    DEFAULT_AGGREGATORS,
    DEFAULT_CALENDAR_WHITELIST,
    RemoteCalendar,
)
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpAppend, OpSHA256
from opentimestamps.core.serialize import (
    BytesDeserializationContext,
    BytesSerializationContext,
    DeserializationError,
)
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

from science_cove.errors import ScienceCoveError

CALENDARS: Sequence[str] = DEFAULT_AGGREGATORS  # the public calendars the ots client uses
_MIN_CALENDARS = 2  # so one calendar shutting down can't lose a proof
_TIMEOUT = 10  # seconds
_USER_AGENT = "science-cove"


class TimestampError(ScienceCoveError):
    """A proof couldn't be made or read."""


def stamp(data: bytes, calendars: Sequence[str] | None = None) -> bytes:
    """A new, pending proof that ``data`` existed, from at least two calendars."""
    calendars = CALENDARS if calendars is None else calendars
    proof = DetachedTimestampFile(OpSHA256(), Timestamp(hashlib.sha256(data).digest()))
    # 16 random bytes, as the ots client adds, so calendars learn nothing about ``data``.
    commitment = proof.timestamp.ops.add(OpAppend(os.urandom(16))).ops.add(OpSHA256())

    def submit(url: str) -> Timestamp | None:
        try:
            return RemoteCalendar(url, _USER_AGENT).submit(commitment.msg, timeout=_TIMEOUT)
        except Exception:  # offline, timed out, or a bad reply: try the others
            return None

    with ThreadPoolExecutor() as pool:
        replies = [reply for reply in pool.map(submit, calendars) if reply is not None]
    if not replies or len(replies) < min(_MIN_CALENDARS, len(calendars)):
        raise TimestampError(
            f"only {len(replies)} of {len(calendars)} timestamp calendars could be reached"
        )
    for reply in replies:
        commitment.merge(reply)
    return _write(proof)


def upgrade(proof: bytes) -> bytes:
    """``proof`` with any Bitcoin confirmations the calendars now have. Unchanged if
    they have none yet or can't be reached. Only well-known calendars are contacted."""
    detached = _read(proof)
    for node, pending in list(_pending(detached.timestamp)):
        if pending.uri not in DEFAULT_CALENDAR_WHITELIST:
            continue  # a proof could name any server; don't contact unknown ones
        if _bitcoin_heights(node):
            continue  # this calendar's part is already confirmed
        try:
            calendar = RemoteCalendar(pending.uri, _USER_AGENT)
            node.merge(calendar.get_timestamp(node.msg, timeout=_TIMEOUT))
        except Exception:  # not in Bitcoin yet, or unreachable: try again later
            continue
    return _write(detached)


def hash_matches(proof: bytes, data: bytes) -> bool:
    """Whether the SHA-256 recorded in ``proof`` is ``data``'s, i.e. the proof is for
    exactly ``data``."""
    return _read(proof).file_digest == hashlib.sha256(data).digest()


def bitcoin_blocks(proof: bytes) -> list[int]:
    """The Bitcoin block heights ``proof`` claims to reach, lowest first; empty while
    pending. Claims only: nothing here checks them against Bitcoin's actual blocks."""
    return _bitcoin_heights(_read(proof).timestamp)


def _bitcoin_heights(timestamp: Timestamp) -> list[int]:
    attestations = timestamp.all_attestations()
    return sorted(
        {a.height for _, a in attestations if isinstance(a, BitcoinBlockHeaderAttestation)}
    )


def _pending(timestamp: Timestamp) -> Iterator[tuple[Timestamp, PendingAttestation]]:
    """Every pending attestation in ``timestamp``, with the node it belongs to."""
    for attestation in timestamp.attestations:
        if isinstance(attestation, PendingAttestation):
            yield timestamp, attestation
    for child in timestamp.ops.values():
        yield from _pending(child)


def _read(proof: bytes) -> DetachedTimestampFile:
    try:
        ctx = BytesDeserializationContext(proof)
        detached = DetachedTimestampFile.deserialize(ctx)
        ctx.assert_eof()
    except DeserializationError as e:
        raise TimestampError(f"not an OpenTimestamps proof ({e})") from e
    return detached


def _write(detached: DetachedTimestampFile) -> bytes:
    ctx = BytesSerializationContext()
    detached.serialize(ctx)
    return ctx.getbytes()
