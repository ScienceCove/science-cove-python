import base64
import hashlib
from pathlib import Path

import pytest

from scicove.cove import Cove, InvalidCoveError, make_cove, parse_cove, timestamped_data
from scicove.records import Record, make_record

VECTORS = Path(__file__).parent / "vectors"
# Real signatures of b"hello science cove\n", one per accepted key type.
SIGNATURES = {
    name: (VECTORS / f"{name}.sig").read_bytes()
    for name in ("ed25519", "ed25519-sk", "mldsa44-ed25519")
}
SIG = SIGNATURES["ed25519"]
PROOF = (VECTORS / "confirmed.ots").read_bytes()
STATEMENT = make_record(Record("0000-0002-1825-0097", hashlib.sha256(b"paper").hexdigest()))
GOOD = make_cove(Cove(STATEMENT, SIG, PROOF))
PROOF_BLOCK = GOOD.removeprefix(STATEMENT + SIG)


@pytest.mark.parametrize("proof", [None, PROOF], ids=["unstamped", "stamped"])
@pytest.mark.parametrize("signature", SIGNATURES.values(), ids=list(SIGNATURES))
def test_round_trip(signature: bytes, proof: bytes | None) -> None:
    cove = Cove(STATEMENT, signature, proof)
    data = make_cove(cove)
    assert data.startswith(STATEMENT + signature)  # signed bytes kept exactly
    assert parse_cove(data) == cove


def test_layout() -> None:
    lines = GOOD.split(b"\n")
    assert lines[-1] == b""  # final LF
    assert all(lines[:-1])  # no blank lines
    armored = GOOD.removeprefix(STATEMENT).split(b"\n")  # record lines can be longer
    assert max(len(line) for line in armored) == 70
    assert lines[-2] == b"-----END OPENTIMESTAMPS PROOF-----"


def test_timestamped_data_is_the_file_before_its_proof() -> None:
    unstamped = make_cove(Cove(STATEMENT, SIG))
    assert timestamped_data(Cove(STATEMENT, SIG, PROOF)) == unstamped
    assert unstamped + PROOF_BLOCK == GOOD
    # The proof's digest, as `cat statement ed25519.sig | shasum -a 256` gives it.
    expected = "e3b6cc67b59ad2718c682c4b43542b00c80b6dd1bb2dabae21df84fd41d1fa19"
    assert hashlib.sha256(unstamped).hexdigest() == expected


def test_reads_crlf_as_lf() -> None:
    """As Git on Windows checks it out: read as the LF bytes that were signed and stamped,
    and written back with LF. A lone CR isn't a line ending, so it's still refused."""
    assert parse_cove(GOOD.replace(b"\n", b"\r\n")) == parse_cove(GOOD)
    assert make_cove(parse_cove(GOOD.replace(b"\n", b"\r\n"))) == GOOD
    with pytest.raises(InvalidCoveError, match="carriage return"):
        parse_cove(GOOD.replace(b"\n", b"\r", 1))


def test_ignores_a_byte_order_mark() -> None:
    """As some Windows editors and PowerShell's -Encoding UTF8 save it: it wasn't signed."""
    bom = b"\xef\xbb\xbf"
    assert parse_cove(bom + GOOD) == parse_cove(GOOD)
    assert parse_cove(bom + GOOD.replace(b"\n", b"\r\n")) == parse_cove(GOOD)
    assert make_cove(parse_cove(bom + GOOD)) == GOOD


@pytest.mark.parametrize(
    "data",
    [
        b"",
        GOOD[:-1],  # no final newline
        GOOD + b"\n",  # blank line at the end
        GOOD.replace(SIG, b"\n" + SIG),  # blank line
        SIG + PROOF_BLOCK,  # no statement
        STATEMENT + PROOF_BLOCK,  # no signature
        STATEMENT + PROOF_BLOCK + SIG,  # proof first
        STATEMENT + SIG + SIG,  # two signatures
        GOOD + PROOF_BLOCK,  # two proofs
        GOOD.replace(b"SSH SIGNATURE", b"PGP SIGNATURE"),
        GOOD + b"more\n",  # text after the proof
        GOOD.replace(b"orcid", "orcíd".encode()),  # not ASCII
        GOOD.replace(b"orcid: ", b"orcid:\t"),
        b"\xef\xbb\xbf" * 2 + GOOD,  # only one byte order mark is ignored
    ],
)
def test_parse_rejects(data: bytes) -> None:
    with pytest.raises(InvalidCoveError, match=r"not a Science Cove \.cove file"):
        parse_cove(data)


def _rewrap(block: bytes, width: int, strip: bytes = b"") -> bytes:
    lines = block.splitlines(keepends=True)
    body = b"".join(line.strip() for line in lines[1:-1]).rstrip(strip)
    middle = b"".join(body[i : i + width] + b"\n" for i in range(0, len(body), width))
    return lines[0] + middle + lines[-1]


@pytest.mark.parametrize(
    ("data", "part"),
    [
        (STATEMENT + _rewrap(SIG, 64) + PROOF_BLOCK, "ssh signature"),
        (STATEMENT + _rewrap(SIG, 70, strip=b"=") + PROOF_BLOCK, "ssh signature"),  # no padding
        (STATEMENT + SIG + _rewrap(PROOF_BLOCK, 76), "opentimestamps proof"),
    ],
)
def test_rejects_other_base64_layouts(data: bytes, part: str) -> None:
    with pytest.raises(InvalidCoveError, match=f"the {part} isn't base64 with padding, 70"):
        parse_cove(data)


def test_rejects_a_signature_block_that_is_not_ssh() -> None:
    junk = b"-----BEGIN SSH SIGNATURE-----\n" + base64.b64encode(b"hello") + b"\n"
    junk += b"-----END SSH SIGNATURE-----\n"
    with pytest.raises(InvalidCoveError, match="isn't an SSH signature"):
        parse_cove(STATEMENT + junk)


@pytest.mark.parametrize(
    "cove",
    [
        Cove(STATEMENT[:-1], SIG),  # statement without its final newline
        Cove(b"", SIG),
        Cove(STATEMENT + SIG, SIG),  # a signature inside the statement
        Cove(STATEMENT, b"extra line\n" + SIG),  # parts that don't separate cleanly
        Cove(STATEMENT, b"not a signature\n"),
        Cove(STATEMENT, SIG, b""),  # an empty proof
    ],
)
def test_make_rejects(cove: Cove) -> None:
    with pytest.raises(InvalidCoveError, match=r"invalid \.cove file"):
        make_cove(cove)
