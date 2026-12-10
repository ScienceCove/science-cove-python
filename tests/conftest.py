import json
import os
import subprocess
from pathlib import Path

import pytest

from scicove.keys import ssh_keygen
from scicove.timestamps import Block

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
