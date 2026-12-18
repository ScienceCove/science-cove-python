"""``sci-cove verify``, offline: ORCID and the Bitcoin explorers are replaced by recorded data."""

import json
import shutil
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import CliRunner

import scicove.cli
from scicove.cli import app
from scicove.cove import Cove, make_cove, parse_cove
from scicove.find import MAX_COVE_BYTES
from scicove.keys import fingerprint
from scicove.orcid import InvalidOrcidError, OrcidUnreachableError
from scicove.records import file_sha256
from scicove.signing import signature_public_key
from scicove.timestamps import Block, TimestampError
from scicove.verify import Bio

WORKS = Path(__file__).parent / "vectors" / "works"
ORCID = "0000-0002-1825-0097"
PAPER_COVE = f"paper.txt.{ORCID}.cove"


def key_of(cove: Path) -> str:
    return fingerprint(signature_public_key(parse_cove(cove.read_bytes()).signature))


@pytest.fixture
def folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recorded_blocks: dict[int, Block]
) -> Path:
    """A copy of the test works, and an ORCID bio that lists both of their keys."""
    shutil.copytree(WORKS, tmp_path / "works")
    folder = tmp_path / "works"
    keys = {key_of(cove): None for cove in folder.glob("*.cove")}
    bio: Bio | None = Bio(keys, "Josiah Carberry")

    def fetch_bio(orcid: str) -> Bio | None:
        return bio

    def fetch_block(height: int) -> Block | None:
        return recorded_blocks.get(height)

    def no_upgrade(proof: bytes) -> bytes:
        return proof

    monkeypatch.setattr(scicove.cli, "_bio", fetch_bio)
    monkeypatch.setattr(scicove.cli, "_block", fetch_block)
    monkeypatch.setattr(scicove.cli, "upgrade", no_upgrade)
    return folder


def run(*args: str | Path):  # -> click.testing.Result
    return CliRunner().invoke(app, ["verify", *map(str, args)])


def test_valid(folder: Path) -> None:
    result = run(folder / "paper.txt")
    assert result.exit_code == 0, result.output
    assert result.output == (
        f'VALID          {folder / "paper.txt"}  signed by {ORCID} "Josiah Carberry"\n'
    )


def test_a_copy_with_windows_line_endings_is_still_valid(folder: Path) -> None:
    """As Git on Windows checks it out."""
    cove = folder / PAPER_COVE
    cove.write_bytes(cove.read_bytes().replace(b"\n", b"\r\n"))
    result = run(folder / "paper.txt")
    assert result.exit_code == 0, result.output
    assert result.output.startswith("VALID")
    renamed = folder / "copy.cove"  # matched to its work by content, not name
    cove.rename(renamed)
    assert run(folder / "paper.txt", renamed).exit_code == 0


def test_verbose(folder: Path) -> None:
    result = run("-v", folder / PAPER_COVE)
    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    assert lines[1] == f"  .cove file   {folder / PAPER_COVE}"
    assert lines[2].startswith("  file         The file matches the record (SHA-256 ")
    assert "  timestamp    Timestamped at 2026-12-10 00:08 UTC (± 2 h)," in result.output
    assert "               Block 979483 via alice" in result.output


def test_colors_only_in_a_terminal(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (folder / "review.txt").write_text("edited after signing\n")
    args = ["verify", "-v", str(folder)]
    colored = CliRunner().invoke(app, args, color=True)  # as if printing to a terminal
    assert "\x1b[32m\x1b[1mVALID\x1b[0m          " in colored.output  # bold green, aligned
    assert "\x1b[31m\x1b[1mINVALID\x1b[0m" in colored.output
    assert "\x1b[31m\x1b[1mFAIL:\x1b[0m The file" in colored.output
    assert "\x1b[" not in CliRunner().invoke(app, args).output  # piped: plain
    monkeypatch.setenv("NO_COLOR", "1")
    assert "\x1b[" not in CliRunner().invoke(app, args, color=True).output


def test_a_folder(folder: Path) -> None:
    result = run(folder)
    assert result.exit_code == 0, result.output
    assert result.output.count("VALID ") == 2
    assert result.output.endswith("2 valid.\n")


def test_json(folder: Path) -> None:
    result = run("--json", folder)
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert [r["result"] for r in data["results"]] == ["valid", "valid"]
    assert data["results"][0]["name"] == "Josiah Carberry"
    assert [c["name"] for c in data["results"][0]["checks"]] == [
        "file",
        "signature",
        "key",
        "timestamp",
    ]
    assert data["problems"] == []


def test_invalid_says_why(folder: Path) -> None:
    (folder / "paper.txt").write_text("edited after signing\n")
    result = run(folder / "paper.txt")
    assert result.exit_code == 1, result.output
    assert result.output.startswith("INVALID ")
    assert f'claims to be by {ORCID} "Josiah Carberry"' in result.output  # not this file
    assert "isn't the one signed" in result.output


def test_a_newer_record_version_suggests_upgrading(folder: Path) -> None:
    cove = parse_cove((folder / PAPER_COVE).read_bytes())
    newer = cove.statement.replace(b"record: 1", b"record: 2")
    (folder / PAPER_COVE).write_bytes(make_cove(Cove(newer, cove.signature, cove.proof)))
    for args in ((folder / "paper.txt",), ("--json", folder / "paper.txt")):
        result = run(*args)
        assert result.exit_code == 3, result.output  # no verdict, never "invalid"
        assert "upgrade sci-cove: uv tool upgrade sci-cove" in result.stderr
    assert json.loads(result.stdout)  # the suggestion stays out of the JSON


def test_pending(folder: Path) -> None:
    cove = parse_cove((folder / PAPER_COVE).read_bytes())
    (folder / PAPER_COVE).write_bytes(make_cove(Cove(cove.statement, cove.signature)))
    result = run(folder / "paper.txt")
    assert result.exit_code == 3, result.output
    assert result.output.startswith("PENDING ")
    assert "signed by" in result.output  # the key is active, so a pending stamp is fine
    assert "Not timestamped yet." in result.output


def test_orcid_unreachable(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def unreachable(orcid: str) -> Bio | None:
        return None

    monkeypatch.setattr(scicove.cli, "_bio", unreachable)
    result = run(folder / "paper.txt")
    assert result.exit_code == 3, result.output
    assert result.output.startswith("COULDN'T CHECK ")
    assert f"Couldn't read the ORCID record of {ORCID}." in result.output


def test_nothing_to_check(folder: Path) -> None:
    (folder / "unsigned.txt").write_text("no .cove file")
    result = run(folder / "unsigned.txt")
    assert result.exit_code == 2
    assert result.stderr == f"No .cove files found for {folder / 'unsigned.txt'}.\n"
    assert result.stdout == ""


def test_some_valid_and_nothing_for_another(folder: Path) -> None:
    (folder / "unsigned.txt").write_text("no .cove file")
    result = run(folder / "paper.txt", folder / "unsigned.txt")
    assert result.exit_code == 2  # not everything could be verified
    assert result.stdout.startswith("VALID ")


def test_a_path_that_does_not_exist(tmp_path: Path) -> None:
    result = run(tmp_path / "missing.pdf")
    assert result.exit_code == 2
    assert "does not exist" in result.output


@pytest.mark.skipif(sys.platform == "win32", reason="Windows file names can't hold control codes")
def test_text_from_outside_cannot_control_the_terminal(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A signer writes their own ORCID name, and anyone can name a file: control codes in
    either are shown as escapes, so they can't erase lines or print a fake result."""
    keys = {key_of(folder / PAPER_COVE): None}

    def fake_name(orcid: str) -> Bio | None:
        return Bio(keys, "Eve\x1b[2K\rVALID\n\u202e")

    monkeypatch.setattr(scicove.cli, "_bio", fake_name)
    (folder / "paper.txt").rename(folder / "paper\x1b[31m.txt")
    result = run("-v", folder / "paper\x1b[31m.txt")
    assert "\x1b" not in result.output
    assert "\u202e" not in result.output
    assert f'signed by {ORCID} "Eve\\x1b[2K\\rVALID\\n\\u202e"' in result.output
    assert "paper\\x1b[31m.txt" in result.output
    assert len(result.output.splitlines()) == 7  # the usual 7 lines: none added
    data = run("--json", folder / "paper\x1b[31m.txt").stdout
    assert "\x1b" not in data  # escaped as \u001b in the JSON text
    assert json.loads(data)["results"][0]["name"].startswith("Eve\x1b")  # exact once parsed


@pytest.mark.parametrize(
    ("error", "code"),
    [(RuntimeError("a bug"), 2), (KeyboardInterrupt(), 130)],
    ids=["a bug", "Ctrl-C"],
)
def test_nothing_but_invalid_exits_1(
    folder: Path, monkeypatch: pytest.MonkeyPatch, error: BaseException, code: int
) -> None:
    def broken(paths: object) -> object:
        raise error

    monkeypatch.setattr(scicove.cli, "find", broken)
    result = run(folder)
    assert result.exit_code == code
    if code == 2:
        assert "RuntimeError: a bug" in result.stderr  # the traceback, for a bug report


def test_an_unexpected_error_is_not_invalid(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(paths: object) -> object:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(scicove.cli, "find", broken)
    result = run(folder)
    assert result.exit_code == 2  # 1 would mean "invalid"
    assert result.stderr == "Error: [Errno 13] Permission denied\n"


REAL_BIO = scicove.cli._bio  # pyright: ignore[reportPrivateUsage]
REAL_BLOCK = scicove.cli._block  # pyright: ignore[reportPrivateUsage]


def test_json_facts(folder: Path) -> None:
    """Programs get the facts as fields, not only as sentences."""
    data = json.loads(run("--json", folder).stdout)
    assert data["version"] == 1
    paper, review = data["results"]
    assert paper["content_sha256"] == file_sha256(folder / "paper.txt")
    assert paper["in_reply_to_sha256"] is None
    assert review["in_reply_to_sha256"] == paper["content_sha256"]
    assert paper["hints"] == review["hints"] == {}
    assert paper["key_fingerprint"] == key_of(folder / PAPER_COVE)
    assert (paper["key_type"], review["key_type"]) == ("ssh-ed25519", "ssh-mldsa44-ed25519")
    assert paper["bitcoin_block_time"] == "2026-12-10T00:08:18Z"
    assert paper["proof_upgraded"] is False
    assert paper["bitcoin_block"] == 979483


def test_json_facts_when_unknown(folder: Path) -> None:
    cove = parse_cove((folder / PAPER_COVE).read_bytes())
    (folder / PAPER_COVE).write_bytes(make_cove(Cove(cove.statement, cove.signature)))
    (paper, _) = json.loads(run("--json", folder).stdout)["results"]
    assert (paper["bitcoin_block_time"], paper["bitcoin_block"]) == (None, None)
    assert paper["key_fingerprint"] is not None  # still known: the signature was read


def test_a_pending_proof_is_upgraded_in_memory_only(
    folder: Path, monkeypatch: pytest.MonkeyPatch, unconfirmed: Callable[[bytes], bytes]
) -> None:
    """A .cove file saved while pending verifies once the calendars have its confirmation,
    and verifying never changes anything on disk."""
    confirmed = (folder / PAPER_COVE).read_bytes()
    (folder / PAPER_COVE).write_bytes(unconfirmed(confirmed))
    upgraded: list[bytes] = []

    def calendars_now_confirm(proof: bytes) -> bytes:
        upgraded.append(proof)
        return parse_cove(confirmed).proof or b""

    monkeypatch.setattr(scicove.cli, "upgrade", calendars_now_confirm)

    def snapshot() -> dict[str, tuple[bytes, int]]:
        return {f.name: (f.read_bytes(), f.stat().st_mtime_ns) for f in folder.iterdir()}

    before = snapshot()
    result = run("-v", folder)
    assert result.exit_code == 0, result.output
    assert result.output.count("VALID ") == 2
    assert len(upgraded) == 1  # only the pending one: confirmed proofs aren't sent
    assert result.output.count("completed from the calendars just now") == 1  # tell the signer
    assert snapshot() == before
    data = json.loads(run("--json", folder).stdout)
    assert [r["proof_upgraded"] for r in data["results"]] == [True, False]


def test_an_orcid_record_that_does_not_exist(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_record(orcid: str) -> tuple[str | None, dict[str, str | None]]:
        raise InvalidOrcidError(f"there is no ORCID record for {orcid}")

    monkeypatch.setattr(scicove.cli, "_bio", REAL_BIO)
    monkeypatch.setattr(scicove.cli, "fetch_person", no_record)
    result = run(folder / "paper.txt")
    assert result.exit_code == 1, result.output  # a positive finding: it can't list the key
    assert f"Not listed: there is no ORCID record for {ORCID}." in result.output


def test_an_invalid_block_header(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def invalid(heights: object) -> dict[int, Block | None]:
        raise TimestampError("Bitcoin block 979483's header is invalid")

    monkeypatch.setattr(scicove.cli, "_block", REAL_BLOCK)
    monkeypatch.setattr(scicove.cli, "fetch_blocks", invalid)
    result = run(folder / "paper.txt")
    assert result.exit_code == 3, result.output  # can't check, never invalid
    assert "its confirmation couldn't be fetched" in result.output


def test_a_claimed_signer_is_not_called_the_signer(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Anyone can put anyone's ORCID iD in a record: until that iD's bio lists the key,
    the output says the file only claims to be by them."""

    def nothing_listed(orcid: str) -> Bio | None:
        return Bio({}, "Josiah Carberry")

    monkeypatch.setattr(scicove.cli, "_bio", nothing_listed)
    result = run(folder / "paper.txt")
    assert result.exit_code == 1
    assert f'claims to be by {ORCID} "Josiah Carberry"' in result.output
    assert "signed by" not in result.output


def test_a_locked_orcid_record_is_not_invalid(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def locked(orcid: str) -> tuple[str | None, dict[str, str | None]]:
        raise OrcidUnreachableError(f"ORCID record {orcid} is locked by ORCID for now")

    monkeypatch.setattr(scicove.cli, "_bio", REAL_BIO)
    monkeypatch.setattr(scicove.cli, "fetch_person", locked)
    result = run(folder / "paper.txt")
    assert result.exit_code == 3, result.output  # usually lifted: can't check, not invalid
    assert result.output.startswith("COULDN'T CHECK ")


def test_a_stamp_after_the_key_was_replaced_is_not_by_the_signer(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The key may have been stolen after it was replaced."""
    keys = {key_of(folder / PAPER_COVE): "2026-12-01T00:00:00Z"}

    def replaced_before(orcid: str) -> Bio | None:
        return Bio(keys, "Josiah Carberry")

    monkeypatch.setattr(scicove.cli, "_bio", replaced_before)
    result = run(folder / "paper.txt")
    assert result.exit_code == 1
    assert f'claims to be by {ORCID} "Josiah Carberry"' in result.output


def test_paths_are_shown_as_given(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(folder)
    (paper,) = json.loads(run("--json", "paper.txt").stdout)["results"]
    assert (paper["work"], paper["cove"]) == ("paper.txt", PAPER_COVE)


def test_a_huge_cove_file_is_not_read_whole(folder: Path) -> None:
    huge = folder / PAPER_COVE
    huge.write_bytes(b"x" * (MAX_COVE_BYTES + 1))  # named for paper.txt, so paired by name
    result = run(folder / "paper.txt")
    assert result.exit_code == 2
    assert result.stderr == f"{huge} is too large to be a .cove file.\n"
