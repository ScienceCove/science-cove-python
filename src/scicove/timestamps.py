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
from collections.abc import Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx
from bitcoin.core import CBlockHeader, CheckBlockHeader, b2lx
from opentimestamps.calendar import (
    DEFAULT_AGGREGATORS,
    DEFAULT_CALENDAR_WHITELIST,
    RemoteCalendar,
)
from opentimestamps.core.notary import (
    BitcoinBlockHeaderAttestation,
    PendingAttestation,
    VerificationError,
)
from opentimestamps.core.op import OpAppend, OpSHA256
from opentimestamps.core.serialize import (
    BytesDeserializationContext,
    BytesSerializationContext,
    DeserializationError,
)
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

from scicove.errors import ScienceCoveError

CALENDARS: Sequence[str] = DEFAULT_AGGREGATORS  # the public calendars the ots client uses
_MIN_CALENDARS = 2  # so one calendar shutting down can't lose a proof
_TIMEOUT = 10  # seconds
_USER_AGENT = "sci-cove"
EXPLORERS: Sequence[str] = ("https://mempool.space/api", "https://blockstream.info/api")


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
    """The Bitcoin block heights written in ``proof`` (lowest first and empty while pending)
    Since anyone can write a block number into a proof, use ``confirmed_time`` to
    check the times/heights against Bitcoin itself."""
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


def pending_calendars(proof: bytes) -> list[str]:
    """The calendars (hostnames) that have promised to put ``proof`` into Bitcoin."""
    return sorted({_host(a.uri) for _, a in _pending(_read(proof).timestamp)})


@dataclass(frozen=True)
class Block:
    """A Bitcoin block header that hashes to its block and meets the difficulty target it
    states. The explorers it came from agreed on it; the difficulty isn't compared with
    the real chain's."""

    height: int
    hash: str
    time: datetime
    sources: tuple[str, ...]  # hostnames of the explorers that returned it
    header: CBlockHeader

    @classmethod
    def check(cls, height: int, block_hash: str, header: bytes, sources: Sequence[str]) -> "Block":
        """A Block from a raw header, if it's valid. Raises TimestampError if not."""
        try:
            parsed = CBlockHeader.deserialize(header)
            if b2lx(parsed.GetHash()) != block_hash:
                raise ValueError("header doesn't hash to its block")
            CheckBlockHeader(parsed, cur_time=parsed.nTime)  # proof of work; not our clock
        except Exception as e:  # python-bitcoinlib raises several kinds
            raise TimestampError(f"Bitcoin block {height}'s header is invalid ({e})") from e
        time = datetime.fromtimestamp(parsed.nTime, UTC)
        return cls(height, block_hash, time, tuple(sources), parsed)


@dataclass(frozen=True)
class Confirmation:
    """A Bitcoin block that a proof leads to."""

    height: int
    calendars: tuple[str, ...]  # hostnames of the calendars whose part of the proof leads here
    block: Block | None  # None if the block couldn't be fetched


def confirmations(proof: bytes, blocks: Mapping[int, Block | None]) -> list[Confirmation]:
    """Each Bitcoin block ``proof`` names (lowest first), checked against ``blocks``: the
    proof must lead to the block's merkle root. Raises TimestampError if it doesn't, or
    if the proof is damaged."""
    timestamp = _read(proof).timestamp
    calendars: dict[int, set[str]] = {}
    for node, pending in _pending(timestamp):
        for height in _bitcoin_heights(node):
            calendars.setdefault(height, set()).add(_host(pending.uri))
    for digest, attestation in timestamp.all_attestations():
        if not isinstance(attestation, BitcoinBlockHeaderAttestation):
            continue
        block = blocks.get(attestation.height)
        if block is None:
            continue  # can't check this block right now
        try:
            attestation.verify_against_blockheader(digest, block.header)
        except VerificationError as e:
            raise TimestampError(
                f"the proof doesn't match Bitcoin block {attestation.height}"
            ) from e
    return [
        Confirmation(height, tuple(sorted(calendars.get(height, ()))), blocks.get(height))
        for height in _bitcoin_heights(timestamp)
    ]


def fetch_blocks(heights: Iterable[int]) -> dict[int, Block | None]:
    """The block at each height, or None for any that can't be checked yet (explorers
    unreachable or not yet agreeing). Raises TimestampError if a header is invalid."""
    with httpx.Client(timeout=_TIMEOUT) as http:
        return {height: _fetch_block(http, height) for height in heights}


def confirmed_time(proof: bytes) -> datetime | None:
    """When ``proof`` was confirmed in Bitcoin (UTC, accurate to about 2 hours): the
    earliest time among the blocks it names that check out (see ``Block`` and
    ``confirmations``). None while pending or if no block can be checked yet. Raises
    TimestampError if a block doesn't match the proof, a header is invalid, or the proof
    is damaged."""
    found = confirmations(proof, fetch_blocks(bitcoin_blocks(proof)))
    times = [c.block.time for c in found if c.block is not None]
    return min(times) if times else None


def _fetch_block(http: httpx.Client, height: int) -> Block | None:
    """Block ``height``, if every explorer gives the same valid header; None if they
    can't be reached or don't agree yet."""
    answers: set[tuple[str, str]] = set()
    for explorer in EXPLORERS:
        try:
            block_hash = http.get(f"{explorer}/block-height/{height}").raise_for_status().text
            raw = http.get(f"{explorer}/block/{block_hash}/header").raise_for_status().text
        except httpx.HTTPError:
            return None
        answers.add((block_hash, raw))
    if len(answers) != 1:
        return None  # e.g. one lags, or a fresh block was briefly replaced: check later
    ((block_hash, raw),) = answers
    try:
        header = bytes.fromhex(raw)
    except ValueError as e:
        raise TimestampError(f"Bitcoin block {height}'s header is invalid ({e})") from e
    return Block.check(height, block_hash, header, [_host(e) for e in EXPLORERS])


def _host(url: str) -> str:
    return urlsplit(url).hostname or url
