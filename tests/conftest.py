# The opentimestamps library has no type hints, so pyright can't check its types here.
# pyright: reportMissingTypeStubs=false, reportUnknownMemberType=false
# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false

import json
import os
import subprocess
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
from opentimestamps.core.timestamp import Timestamp

from scicove.cove import make_cove, parse_cove
from scicove.keys import ssh_keygen
from scicove.timestamps import (
    Block,
    _read,  # pyright: ignore[reportPrivateUsage]
    _write,  # pyright: ignore[reportPrivateUsage]
)

VECTORS = Path(__file__).parent / "vectors"


@pytest.fixture
def post_quantum() -> None:
    """Skip the test unless ssh-keygen supports post-quantum keys (OpenSSH 10.6+), or fail
    if ``COVE_REQUIRE_POST_QUANTUM`` is set (in CI, so the tests can't silently stop running)."""
    command = [ssh_keygen(), "-l", "-f", str(VECTORS / "mldsa44-ed25519.pub")]
    if subprocess.run(command, capture_output=True).returncode != 0:
        reason = f"{ssh_keygen()} doesn't support post-quantum keys (needs OpenSSH 10.6+)"
        if os.environ.get("COVE_REQUIRE_POST_QUANTUM"):
            pytest.fail(reason)
        pytest.skip(reason)


@pytest.fixture
def recorded_blocks() -> dict[int, Block]:
    """Real Bitcoin headers for the blocks the test proofs name, so tests need no network."""
    recorded = json.loads((VECTORS / "blocks.json").read_text())
    sources = ("mempool.space", "blockstream.info")
    return {
        int(height): Block.check(int(height), b["hash"], bytes.fromhex(b["header"]), sources)
        for height, b in recorded.items()
    }


@pytest.fixture
def unconfirmed() -> Callable[[bytes], bytes]:
    """A function that gives a .cove file as it was while pending: without its proof's
    Bitcoin confirmations."""
    return _unconfirmed


def _unconfirmed(cove: bytes) -> bytes:
    """``cove`` with its proof's Bitcoin confirmations removed: as it was while pending."""
    parsed = parse_cove(cove)
    assert parsed.proof is not None
    detached = _read(parsed.proof)

    def strip(node: Timestamp) -> bool:
        """Remove Bitcoin attestations, and branches left empty. Whether anything is left."""
        for attestation in list(node.attestations):
            if isinstance(attestation, BitcoinBlockHeaderAttestation):
                node.attestations.remove(attestation)
        for op, child in list(node.ops.items()):
            if not strip(child):
                del node.ops[op]
        return bool(node.attestations or node.ops)

    strip(detached.timestamp)
    return make_cove(replace(parsed, proof=_write(detached)))
