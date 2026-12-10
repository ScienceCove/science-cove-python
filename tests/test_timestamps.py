# The opentimestamps library has no type hints, so pyright can't check its types here.
# pyright: reportMissingTypeStubs=false, reportUnknownMemberType=false
# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from bitcoin.core import CBlockHeader, b2lx
from opentimestamps.calendar import DEFAULT_CALENDAR_WHITELIST
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import BytesDeserializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

from scicove import timestamps
from scicove.timestamps import (
    CALENDARS,
    Block,
    TimestampError,
    _pending,  # pyright: ignore[reportPrivateUsage]
    _write,  # pyright: ignore[reportPrivateUsage]
    bitcoin_blocks,
    confirmations,
    confirmed_time,
    hash_matches,
    pending_calendars,
    stamp,
    upgrade,
)

VECTORS = Path(__file__).parent / "vectors"
# A real proof, confirmed in Bitcoin (from the Rust repo), and the bytes it proves.
CONFIRMED = (VECTORS / "confirmed.ots").read_bytes()
CONFIRMED_DATA = (VECTORS / "confirmed.bin").read_bytes()
OFFLINE = "https://127.0.0.1:9"  # nothing listens there


def read(proof: bytes) -> DetachedTimestampFile:
    return DetachedTimestampFile.deserialize(BytesDeserializationContext(proof))


def test_stamp() -> None:  # the real calendars
    proof = stamp(b"hello science cove\n")
    detached = read(proof)
    assert detached.file_digest == hashlib.sha256(b"hello science cove\n").digest()
    pending = [a for _, a in detached.timestamp.all_attestations()]
    assert len(pending) >= 2
    assert all(isinstance(a, PendingAttestation) for a in pending)
    assert all(a.uri in DEFAULT_CALENDAR_WHITELIST for a in pending)
    assert bitcoin_blocks(proof) == []  # pending until it reaches Bitcoin
    assert bitcoin_blocks(upgrade(proof)) == []  # minutes old: not in Bitcoin yet


def test_stamp_survives_one_calendar_down() -> None:
    assert bitcoin_blocks(stamp(b"x", [*CALENDARS[:2], OFFLINE])) == []


def test_stamp_needs_two_calendars() -> None:
    with pytest.raises(TimestampError, match="only 1 of 3"):
        stamp(b"x", [CALENDARS[0], OFFLINE, "https://127.0.0.1:8"])
    with pytest.raises(TimestampError, match="only 0 of 0"):
        stamp(b"x", [])


def test_confirmed_proof() -> None:
    assert hash_matches(CONFIRMED, CONFIRMED_DATA)
    assert not hash_matches(CONFIRMED, CONFIRMED_DATA + b"x")
    assert bitcoin_blocks(CONFIRMED) == [953434, 953467, 953472]
    assert bitcoin_blocks(upgrade(CONFIRMED)) == [953434, 953467, 953472]


def test_upgrade_fetches_confirmations() -> None:  # the real calendars
    # Cut the Bitcoin paths off the confirmed proof, leaving only the calendars' promises.
    detached = read(CONFIRMED)
    for node, _ in list(_pending(detached.timestamp)):
        node.ops.clear()
    pending = _write(detached)
    assert bitcoin_blocks(pending) == []
    assert bitcoin_blocks(upgrade(pending)) == [953434, 953467, 953472]


@pytest.mark.parametrize("proof", [b"", b"not a proof", CONFIRMED[:-5], CONFIRMED + b"extra"])
def test_rejects_damaged_proofs(proof: bytes) -> None:
    with pytest.raises(TimestampError, match="not an OpenTimestamps proof"):
        bitcoin_blocks(proof)


def test_upgrade_never_contacts_unknown_servers(monkeypatch: pytest.MonkeyPatch) -> None:
    contacted: list[str] = []

    def record(url: str, *args: object) -> None:  # stands in for RemoteCalendar
        contacted.append(url)

    monkeypatch.setattr(timestamps, "RemoteCalendar", record)
    detached = DetachedTimestampFile(OpSHA256(), Timestamp(hashlib.sha256(b"x").digest()))
    detached.timestamp.attestations.add(PendingAttestation("https://evil.example.com"))
    proof = _write(detached)
    assert upgrade(proof) == proof
    assert contacted == []


def test_confirmed_time() -> None:  # the real explorers
    assert confirmed_time(CONFIRMED) == datetime(2026, 6, 12, 23, 9, 51, tzinfo=UTC)
    assert confirmed_time(stamp(b"x")) is None  # pending


def test_confirmed_time_rejects_a_wrong_block() -> None:
    detached = read(CONFIRMED)  # claim a different, real block for every confirmation
    for node in _nodes(detached.timestamp):
        for attestation in list(node.attestations):
            if isinstance(attestation, BitcoinBlockHeaderAttestation):
                node.attestations.remove(attestation)
                node.attestations.add(BitcoinBlockHeaderAttestation(attestation.height + 1))
    with pytest.raises(TimestampError, match="doesn't match Bitcoin block"):
        confirmed_time(_write(detached))


def test_confirmed_time_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(timestamps, "EXPLORERS", [OFFLINE, "https://127.0.0.1:8"])
    assert confirmed_time(CONFIRMED) is None  # can't check now; not a failure


def _nodes(timestamp: Timestamp) -> list[Timestamp]:
    """Every node in a proof's tree, starting with ``timestamp``."""
    nodes = [timestamp]
    for child in timestamp.ops.values():
        nodes += _nodes(child)
    return nodes


def test_confirmations_offline(recorded_blocks: dict[int, Block]) -> None:
    found = confirmations(CONFIRMED, recorded_blocks)
    assert [c.height for c in found] == [953434, 953467, 953472]
    assert all(c.calendars for c in found)  # each block is reached through a named calendar
    first = found[0].block
    assert first is not None
    assert first.time == datetime(2026, 6, 12, 23, 9, 51, tzinfo=UTC)
    assert first.sources == ("mempool.space", "blockstream.info")
    missing = confirmations(CONFIRMED, {})  # blocks not fetched: reported, not checked
    assert [c.block for c in missing] == [None, None, None]


def test_confirmations_reject_the_wrong_block(recorded_blocks: dict[int, Block]) -> None:
    wrong = {953434: replace(recorded_blocks[953467], height=953434)}
    with pytest.raises(TimestampError, match="doesn't match Bitcoin block 953434"):
        confirmations(CONFIRMED, wrong)


def test_block_check_rejects_bad_headers(recorded_blocks: dict[int, Block]) -> None:
    block = recorded_blocks[953434]
    header = bytes.fromhex(json.loads((VECTORS / "blocks.json").read_text())["953434"]["header"])
    with pytest.raises(TimestampError, match="doesn't hash to its block"):
        Block.check(953434, recorded_blocks[953467].hash, header, ())
    tampered = header[:-1] + bytes([header[-1] ^ 1])  # a different nonce: no proof of work
    tampered_hash = b2lx(CBlockHeader.deserialize(tampered).GetHash())
    with pytest.raises(TimestampError, match="nBits"):
        Block.check(953434, tampered_hash, tampered, ())
    assert Block.check(953434, block.hash, header, ()).time == block.time


def test_pending_calendars() -> None:
    assert pending_calendars(CONFIRMED)  # hostnames, e.g. alice.btc.calendar.opentimestamps.org
    assert all("/" not in calendar for calendar in pending_calendars(CONFIRMED))
