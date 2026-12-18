"""``sci-cove sign``, ``list`` and the works part of ``status``. Offline: ORCID and the timestamp
calendars are replaced by stand-ins (one test uses the real calendars)."""

# The opentimestamps library has no type hints, so pyright can't check its types here.
# pyright: reportMissingTypeStubs=false, reportUnknownMemberType=false
# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false

import hashlib
import json
import shutil
import sys
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path

import pytest
from opentimestamps.core.notary import PendingAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
from typer.testing import CliRunner

import scicove.cli
from scicove import config, timestamps, works
from scicove.cli import app
from scicove.cove import Cove, make_cove, parse_cove
from scicove.keys import Key, fingerprint
from scicove.orcid import UNREADABLE, OrcidUnreachableError, Profile, gen_bio_key_text
from scicove.records import file_sha256, parse_record
from scicove.signing import signature_public_key
from scicove.timestamps import _write  # pyright: ignore[reportPrivateUsage]
from scicove.verify import Bio, Outcome, verify

ORCID = "0000-0002-1825-0097"
VECTORS = Path(__file__).parent / "vectors"
REAL_CALENDARS = timestamps.CALENDARS  # before the fixture switches them off


def pending_proof(data: bytes, calendars: Sequence[str] | None = None) -> bytes:
    """What the calendars return: a proof of ``data`` that's pending, made offline."""
    proof = DetachedTimestampFile(OpSHA256(), Timestamp(hashlib.sha256(data).digest()))
    proof.timestamp.attestations.add(
        PendingAttestation("https://alice.btc.calendar.opentimestamps.org")
    )
    return _write(proof)


@pytest.fixture
def signer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str | None]:
    """``init`` done with a new key, and a stand-in ORCID bio listing it as active. Returns
    that bio's key list, which tests may change."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("COVE_DATA_DIR", str(tmp_path / ".sciencecove"))
    monkeypatch.setattr(timestamps, "CALENDARS", [])

    def profile(orcid: str) -> Profile:
        return Profile("Josiah Carberry", ())

    monkeypatch.setattr(scicove.cli, "fetch_profile", profile)
    init = ["init", "--orcid", ORCID, "--no-passphrase", "--new-key", "-y"]
    assert CliRunner().invoke(app, init).exit_code == 0
    (key,) = config.key_history(tmp_path / ".sciencecove")
    bio: dict[str, str | None] = {fingerprint(key.public_key): None}

    def person(orcid: str) -> tuple[str | None, dict[str, str | None]]:
        return "Josiah Carberry", bio

    monkeypatch.setattr(scicove.cli, "fetch_person", person)
    monkeypatch.setattr(config, "stamp", pending_proof)

    def calendars_have_nothing_new(proof: bytes) -> bytes:
        return proof

    monkeypatch.setattr(config, "upgrade", calendars_have_nothing_new)  # offline
    return bio


@pytest.fixture
def paper(tmp_path: Path) -> Path:
    folder = tmp_path / "papers" / "back-to-bits"
    folder.mkdir(parents=True)
    (folder / "paper.pdf").write_bytes(b"%PDF- a paper")
    return folder / "paper.pdf"


def sign(*args: str | Path):  # -> click.testing.Result
    return CliRunner().invoke(app, ["sign", *map(str, args)])


def store(tmp_path: Path) -> Path:
    return tmp_path / ".sciencecove" / "works"


def test_sign(signer: dict[str, str | None], paper: Path, tmp_path: Path) -> None:
    result = sign(paper)
    assert result.exit_code == 0, result.output
    sha256 = file_sha256(paper)
    assert result.output == (
        f"Signed paper.pdf (SHA-256 {sha256[:12]}…).\n"
        f"Wrote {paper.parent / f'paper.pdf.{ORCID}.cove'}.\n"
        "The .cove file can be shared right away, but wait for the timestamp to finalize\n"
        "(usually within a few hours) before publishing the file or hosting it anywhere\n"
        "permanently. `sci-cove status` shows when it has finalized.\n"
    )
    beside = paper.parent / f"paper.pdf.{ORCID}.cove"
    folder = store(tmp_path) / sha256
    assert (folder / f"paper.pdf.{ORCID}.cove").read_bytes() == beside.read_bytes()
    assert (folder / "copy" / "paper.pdf").read_bytes() == paper.read_bytes()  # what was signed
    work = works.read_work(folder)
    assert work is not None
    assert (work.file, work.paths, work.copied) == ("paper.pdf", (str(paper.resolve()),), True)
    # What anyone verifying will find: valid so far, and waiting on Bitcoin.
    report = verify(sha256, beside.read_bytes(), Bio(signer, "Josiah Carberry"), {})
    outcomes = [c.outcome for c in report.checks]
    assert outcomes == [Outcome.PASS, Outcome.PASS, Outcome.PASS, Outcome.PENDING]


def test_signing_again_keeps_the_first_timestamp(
    signer: dict[str, str | None], paper: Path
) -> None:
    assert sign(paper).exit_code == 0
    beside = paper.parent / f"paper.pdf.{ORCID}.cove"
    first = beside.read_bytes()
    result = sign(paper)
    assert result.exit_code == 0, result.output
    assert result.output.startswith("Already signed on ")
    assert f"{beside} is already there." in result.output
    assert beside.read_bytes() == first


def test_the_same_bytes_elsewhere(
    signer: dict[str, str | None], paper: Path, tmp_path: Path
) -> None:
    assert sign(paper).exit_code == 0
    copy = tmp_path / "final.pdf"
    copy.write_bytes(paper.read_bytes())
    result = sign(copy)
    assert result.exit_code == 0, result.output
    assert "Already signed on" in result.output
    assert (tmp_path / f"final.pdf.{ORCID}.cove").read_bytes() == (
        paper.parent / f"paper.pdf.{ORCID}.cove"
    ).read_bytes()  # named for this file, so verify finds it; the record has no file name
    work = works.read_work(store(tmp_path) / file_sha256(paper))
    assert work is not None
    assert work.paths == (str(paper.resolve()), str(copy.resolve()))


def test_a_review(signer: dict[str, str | None], paper: Path, tmp_path: Path) -> None:
    review = tmp_path / "review.txt"
    review.write_text("A review of the paper.\n")
    for reply_to in (str(paper), file_sha256(paper).upper()):  # a file, or its SHA-256
        (tmp_path / f"review.txt.{ORCID}.cove").unlink(missing_ok=True)
        shutil.rmtree(store(tmp_path), ignore_errors=True)
        result = sign(review, "--in-reply-to", reply_to)
        assert result.exit_code == 0, result.output
        cove = parse_cove((tmp_path / f"review.txt.{ORCID}.cove").read_bytes())
        assert parse_record(cove.statement).in_reply_to_sha256 == file_sha256(paper)
    result = sign(review)  # the same bytes, now not as a reply
    assert result.exit_code == 1
    assert "you already signed this file as a reply to" in str(result.exception)
    assert "add --replace" in str(result.exception)


def test_replace_corrects_a_reply(
    signer: dict[str, str | None], paper: Path, tmp_path: Path
) -> None:
    """Signed as a reply to the wrong work: --replace signs it as asked, in the store and
    next to the file."""
    review = tmp_path / "review.txt"
    review.write_text("A review of the paper.\n")
    wrong = tmp_path / "other.pdf"
    wrong.write_bytes(b"another paper")
    assert sign(review, "--in-reply-to", wrong).exit_code == 0
    (first,) = works.works(tmp_path / ".sciencecove")
    works.write_work(replace(first, signed="2026-12-01T00:00:00Z"))  # signed days ago
    result = sign(review, "--in-reply-to", paper, "--replace")
    assert result.exit_code == 0, result.output
    assert "It replaces your earlier signature of this file" in result.output
    (now,) = works.works(tmp_path / ".sciencecove")
    assert now.signed > "2026-12-01T00:00:00Z"  # the replacement's date, which list shows
    (stored,) = (store(tmp_path) / file_sha256(review)).glob("*.cove")
    beside = tmp_path / f"review.txt.{ORCID}.cove"
    assert stored.read_bytes() == beside.read_bytes()
    record = parse_record(parse_cove(beside.read_bytes()).statement)
    assert record.in_reply_to_sha256 == file_sha256(paper)


def test_dois(signer: dict[str, str | None], paper: Path, tmp_path: Path) -> None:
    """DOIs go in the record as hints, lowercase and sorted; verify shows them unchecked."""
    review = tmp_path / "review.txt"
    review.write_text("A review of the paper.\n")
    doi = "https://doi.org/10.64898/2026.12.12.773582"
    args = ("--in-reply-to", paper, "--in-reply-to-doi", doi, "--content-doi", "10.5281/Zenodo.1")
    result = sign(review, *args)
    assert result.exit_code == 0, result.output
    beside = tmp_path / f"review.txt.{ORCID}.cove"
    record = parse_record(parse_cove(beside.read_bytes()).statement)
    assert record.hints == (
        ("content-doi", "10.5281/zenodo.1"),
        ("in-reply-to-doi", "10.64898/2026.12.12.773582"),
    )
    report = verify(file_sha256(review), beside.read_bytes(), Bio(signer, "Josiah Carberry"), {})
    outcomes = [c.outcome for c in report.checks]
    assert outcomes == [Outcome.PASS, Outcome.PASS, Outcome.PASS, Outcome.PENDING]
    assert (
        "The signer says content-doi: 10.5281/zenodo.1 (not checked)." in report.checks[0].details
    )
    assert sign(review, *args).output.startswith("Already signed on ")  # the same DOIs

    result = sign(review, "--in-reply-to", paper)  # the same reply, without the DOIs
    assert result.exit_code == 1
    assert "you already signed this file with content-doi 10.5281/zenodo.1, in-reply-to-doi" in str(
        result.exception
    )
    assert sign(review, "--in-reply-to", paper, "--replace").exit_code == 0
    assert parse_record(parse_cove(beside.read_bytes()).statement).hints == ()
    result = sign(review, "--in-reply-to", paper, "--content-doi", "10.5281/zenodo.2")
    assert "you already signed this file without a DOI" in str(result.exception)


@pytest.mark.parametrize("option", ["--in-reply-to-doi", "--content-doi"])
@pytest.mark.parametrize(
    "doi", ["zenodo.123", "10.5281/zenodo 123", "https://zenodo.org/records/1"]
)
def test_bad_doi(signer: dict[str, str | None], paper: Path, option: str, doi: str) -> None:
    result = sign(paper, option, doi)
    assert result.exit_code == 1
    assert "isn't a DOI" in str(result.exception)
    assert not (paper.parent / f"paper.pdf.{ORCID}.cove").exists()


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ("unlisted", "your ORCID bio doesn't list your key"),
        ("replaced", "was replaced 2026-12-01T00:00:00Z"),
        ("unreadable", "outside a well-formed key line"),
    ],
)
def test_refuses_a_key_verifiers_would_reject(
    signer: dict[str, str | None], paper: Path, tmp_path: Path, change: str, message: str
) -> None:
    (key,) = signer
    if change == "unlisted":
        signer.clear()
    else:
        signer[key] = "2026-12-01T00:00:00Z" if change == "replaced" else UNREADABLE
    result = sign(paper)
    assert result.exit_code == 1
    assert message in str(result.exception)
    assert not store(tmp_path).exists()  # nothing stored or signed


def test_orcid_unreachable_still_signs(
    signer: dict[str, str | None], paper: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreachable(orcid: str) -> tuple[str | None, dict[str, str | None]]:
        raise OrcidUnreachableError("couldn't reach ORCID (offline)")

    monkeypatch.setattr(scicove.cli, "fetch_person", unreachable)
    result = sign(paper)
    assert result.exit_code == 0, result.output
    assert "your ORCID bio wasn't checked" in result.stderr


def test_calendars_unreachable(
    signer: dict[str, str | None], paper: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config, "stamp", timestamps.stamp)  # no calendars: fails
    result = sign(paper)
    assert result.exit_code == 3, result.output
    assert "Not timestamped yet" in result.output
    beside = paper.parent / f"paper.pdf.{ORCID}.cove"
    assert parse_cove(beside.read_bytes()).proof is None
    # Later, `status` stamps it, in the store and next to the paper.
    monkeypatch.setattr(config, "stamp", pending_proof)

    def listed(orcid: str) -> dict[str, str | None]:
        return signer

    monkeypatch.setattr(scicove.cli, "fetch_listed_keys", listed)
    status = CliRunner().invoke(app, ["status"])
    assert "Works        1 signed: 1 pending (`sci-cove list` for details)" in status.output
    assert status.exit_code == 3  # waiting
    assert parse_cove(beside.read_bytes()).proof is not None


def test_status_reports_a_copy_it_cant_update(
    signer: dict[str, str | None],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    unconfirmed: Callable[[bytes], bytes],
) -> None:
    """The store's .cove file is confirmed, the one next to the paper still pending, and its
    folder can't be written: a problem, as the pending one looks like the one to share."""
    vector = (VECTORS / "works" / f"paper.txt.{ORCID}.cove").read_bytes()
    paper = tmp_path / "paper.txt"
    paper.write_bytes((VECTORS / "works" / "paper.txt").read_bytes())
    folder = store(tmp_path) / file_sha256(paper)
    folder.mkdir(parents=True)
    (folder / f"paper.txt.{ORCID}.cove").write_bytes(vector)
    assert sign(paper).exit_code == 0
    beside = tmp_path / f"paper.txt.{ORCID}.cove"
    beside.write_bytes(unconfirmed(vector))

    def read_only(path: Path, data: bytes) -> None:
        raise PermissionError(13, "Permission denied")

    def listed(orcid: str) -> dict[str, str | None]:
        return signer

    monkeypatch.setattr(works, "write_atomic", read_only)
    monkeypatch.setattr(scicove.cli, "fetch_listed_keys", listed)
    status = CliRunner().invoke(app, ["status"])
    assert "Works        1 signed: 1 finalized (`sci-cove list` for details)" in status.output
    assert f"PROBLEM: couldn't update {beside} (Permission denied)" in status.output
    assert status.exit_code == 1
    assert beside.read_bytes() == unconfirmed(vector)
    listed_works = CliRunner().invoke(app, ["list"]).output
    assert "finalized: ready to publish" in listed_works
    assert "Bitcoin" not in listed_works
    (row,) = json.loads(CliRunner().invoke(app, ["list", "--json"]).output)["works"]
    assert row["bitcoin_blocks"] == [979483]  # still there for scripts


def test_a_new_version_replaces_the_cove_file_of_the_last(
    signer: dict[str, str | None], paper: Path, tmp_path: Path
) -> None:
    """Editing a file and signing it again: the old .cove file next to it is for bytes that
    are no longer there, and a copy is in the store, so it's replaced; nothing is lost."""
    assert sign(paper).exit_code == 0
    beside = paper.parent / f"paper.pdf.{ORCID}.cove"
    first, first_sha256 = beside.read_bytes(), file_sha256(paper)
    paper.write_bytes(b"%PDF- version 2")
    result = sign(paper)
    assert result.exit_code == 0, result.output
    assert "The one for the earlier version is kept in the works store." in result.output
    assert parse_record(parse_cove(beside.read_bytes()).statement).content_sha256 == file_sha256(
        paper
    )
    assert (store(tmp_path) / first_sha256 / f"paper.pdf.{ORCID}.cove").read_bytes() == first


def test_a_new_version_replaces_a_copy_of_the_last_thats_behind(
    signer: dict[str, str | None], tmp_path: Path, unconfirmed: Callable[[bytes], bytes]
) -> None:
    """The last version's .cove file next to it is still pending, the store's is confirmed:
    the same signature is kept, further along, so it can be replaced."""
    paper, folder, vector = _signed_vector(tmp_path)
    (folder / f"paper.txt.{ORCID}.cove").write_bytes(vector)
    (tmp_path / f"paper.txt.{ORCID}.cove").write_bytes(unconfirmed(vector))
    paper.write_text("the next version")
    result = sign(paper)
    assert result.exit_code == 0, result.output
    assert "The one for the earlier version is kept in the works store." in result.output


def test_a_new_version_keeps_a_copy_of_the_last_thats_further_along(
    signer: dict[str, str | None], tmp_path: Path, unconfirmed: Callable[[bytes], bytes]
) -> None:
    """The last version's .cove file next to it is confirmed, the store's still pending:
    replacing it could lose the only confirmed proof."""
    paper, folder, vector = _signed_vector(tmp_path)
    (folder / f"paper.txt.{ORCID}.cove").write_bytes(unconfirmed(vector))
    (tmp_path / f"paper.txt.{ORCID}.cove").write_bytes(vector)
    paper.write_text("the next version")
    result = sign(paper)
    assert result.exit_code == 1
    assert (tmp_path / f"paper.txt.{ORCID}.cove").read_bytes() == vector


def _signed_vector(tmp_path: Path) -> tuple[Path, Path, bytes]:
    """The test vector paper, its store folder (empty) and its confirmed .cove file."""
    paper = tmp_path / "paper.txt"
    paper.write_bytes((VECTORS / "works" / "paper.txt").read_bytes())
    folder = store(tmp_path) / file_sha256(paper)
    folder.mkdir(parents=True)
    return paper, folder, (VECTORS / "works" / f"paper.txt.{ORCID}.cove").read_bytes()


def test_refuses_to_overwrite_a_different_cove_file(
    signer: dict[str, str | None], paper: Path, tmp_path: Path
) -> None:
    beside = paper.parent / f"paper.pdf.{ORCID}.cove"
    beside.write_text("someone else's")
    result = sign(paper)
    assert result.exit_code == 1
    assert "holds a different signed record" in str(result.exception)
    assert beside.read_text() == "someone else's"
    assert not store(tmp_path).exists()


def test_refuses_when_its_cove_file_is_unreadable(
    signer: dict[str, str | None], paper: Path, tmp_path: Path
) -> None:
    """E.g. a folder where the .cove file would go: a clear refusal, not a traceback."""
    (paper.parent / f"paper.pdf.{ORCID}.cove").mkdir()
    result = sign(paper)
    assert result.exit_code == 1
    assert "holds a different signed record" in str(result.exception)
    assert not store(tmp_path).exists()


def test_a_never_stamped_cove_by_an_old_key_is_signed_again(
    signer: dict[str, str | None], tmp_path: Path
) -> None:
    """Stamping it now would date it after that key was replaced, so it would never count."""
    vector = parse_cove((VECTORS / "works" / f"paper.txt.{ORCID}.cove").read_bytes())
    paper = tmp_path / "paper.txt"
    paper.write_bytes((VECTORS / "works" / "paper.txt").read_bytes())
    old = paper.parent / f"paper.txt.{ORCID}.cove"
    old.write_bytes(make_cove(Cove(vector.statement, vector.signature)))  # another key, no proof
    result = sign(paper)
    assert result.exit_code == 0, result.output
    assert result.output.startswith("Signed ")
    (key,) = signer
    assert fingerprint(signature_public_key(parse_cove(old.read_bytes()).signature)) == key


def test_a_confirmed_cove_by_an_old_key_is_kept(
    signer: dict[str, str | None], tmp_path: Path
) -> None:
    """Already timestamped: it counts as long as it came before that key was replaced."""
    vector = (VECTORS / "works" / f"paper.txt.{ORCID}.cove").read_bytes()
    paper = tmp_path / "paper.txt"
    paper.write_bytes((VECTORS / "works" / "paper.txt").read_bytes())
    folder = store(tmp_path) / file_sha256(paper)
    folder.mkdir(parents=True)
    (folder / f"paper.txt.{ORCID}.cove").write_bytes(vector)
    result = sign(paper)
    assert result.exit_code == 0, result.output
    assert "Already signed on" in result.output
    assert "The timestamp is finalized: ready to share and to publish." in result.output
    assert (paper.parent / f"paper.txt.{ORCID}.cove").read_bytes() == vector


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--in-reply-to", "nothing-here"], "neither a file nor a SHA-256"),
        (["--in-reply-to", "abc123"], "neither a file nor a SHA-256"),
    ],
)
def test_bad_in_reply_to(
    signer: dict[str, str | None], paper: Path, args: list[str], message: str
) -> None:
    result = sign(paper, *args)
    assert result.exit_code == 1
    assert message in str(result.exception)


def test_refuses_to_sign_a_cove_file(signer: dict[str, str | None], tmp_path: Path) -> None:
    cove = tmp_path / f"paper.pdf.{ORCID}.cove"
    cove.write_text("x")
    result = sign(cove)
    assert result.exit_code == 1
    assert "is a .cove file" in str(result.exception)


def test_not_set_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, paper: Path) -> None:
    monkeypatch.setenv("COVE_DATA_DIR", str(tmp_path / "nothing"))
    result = sign(paper)
    assert result.exit_code == 1
    assert "Not set up yet" in str(result.exception)


def test_interrupted_signing_leaves_nothing(
    signer: dict[str, str | None], paper: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted(data: bytes, namespace: str, key: Path) -> bytes:
        raise KeyboardInterrupt  # e.g. Ctrl-C at the passphrase or touch prompt

    monkeypatch.setattr(scicove.cli, "sign", interrupted)
    sign(paper)
    assert list(store(tmp_path).iterdir()) == []
    assert not (paper.parent / f"paper.pdf.{ORCID}.cove").exists()


def test_large_works_are_not_copied(
    signer: dict[str, str | None], paper: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COVE_MAX_COPY_MB", "0")
    result = sign(paper)
    assert result.exit_code == 0, result.output
    assert "wasn't copied into the store" in result.stderr
    work = works.read_work(store(tmp_path) / file_sha256(paper))
    assert work is not None
    assert not work.copied


def test_list(signer: dict[str, str | None], paper: Path, tmp_path: Path) -> None:
    assert sign(paper).exit_code == 0
    first = works.read_work(store(tmp_path) / file_sha256(paper))
    assert first is not None
    works.write_work(replace(first, signed="2026-12-10T08:00:00Z"))  # signed an hour earlier
    paper.write_bytes(b"%PDF- version 2")
    assert sign(paper).exit_code == 0
    other = tmp_path / "notes.txt"
    other.write_text("unrelated")
    assert sign(other).exit_code == 0

    result = CliRunner().invoke(app, ["list"])
    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    assert lines[0] == str(Path("~", "notes.txt"))  # the system's own separators
    assert lines[2] == str(Path("~", "papers", "back-to-bits", "paper.pdf"))
    assert lines[3].endswith("pending: ready to share, not to publish")
    assert lines[3][14:26] == file_sha256(paper)[:12]  # newest first
    assert len(lines) == 5

    data = json.loads(CliRunner().invoke(app, ["list", "--json", "back-to-bits"]).stdout)
    assert data["works"][0]["sha256"] == file_sha256(paper)
    assert len(data["works"]) == 2
    assert (
        CliRunner().invoke(app, ["list", "nothing"]).output
        == "No signed works matching 'nothing'.\n"
    )


def test_sign_with_the_real_calendars(  # the real calendars
    signer: dict[str, str | None], paper: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(timestamps, "CALENDARS", REAL_CALENDARS)
    monkeypatch.setattr(config, "stamp", timestamps.stamp)
    result = sign(paper)
    assert result.exit_code == 0, result.output
    proof = parse_cove((paper.parent / f"paper.pdf.{ORCID}.cove").read_bytes()).proof
    assert proof is not None
    assert timestamps.pending_calendars(proof)


def test_a_copy_with_windows_line_endings_is_the_same_signature(
    signer: dict[str, str | None], paper: Path
) -> None:
    """e.g. the work is in a Git repository checked out on Windows: not "another" signature."""
    assert sign(paper).exit_code == 0
    beside = paper.parent / f"paper.pdf.{ORCID}.cove"
    beside.write_bytes(beside.read_bytes().replace(b"\n", b"\r\n"))
    result = sign(paper)
    assert result.exit_code == 0, result.output
    assert "Already signed" in result.output


def test_a_signature_that_does_not_verify_is_signed_again(
    signer: dict[str, str | None], paper: Path, tmp_path: Path
) -> None:
    """A damaged or tampered-with copy in the store isn't "already signed"."""
    assert sign(paper).exit_code == 0
    stored = store(tmp_path) / file_sha256(paper) / f"paper.pdf.{ORCID}.cove"
    mine = parse_cove(stored.read_bytes())
    someone_else = parse_cove((VECTORS / "works" / f"paper.txt.{ORCID}.cove").read_bytes())
    stored.write_bytes(make_cove(Cove(mine.statement, someone_else.signature, mine.proof)))
    result = sign(paper)
    assert result.exit_code == 0, result.output
    assert result.output.startswith("Signed ")
    assert (
        parse_cove(stored.read_bytes()).signature
        == parse_cove((paper.parent / f"paper.pdf.{ORCID}.cove").read_bytes()).signature
    )


def test_a_confirmed_copy_next_to_the_file_is_kept(
    signer: dict[str, str | None], tmp_path: Path, unconfirmed: Callable[[bytes], bytes]
) -> None:
    """The store's copy is still pending, but the one next to the file (e.g. from another
    machine) is confirmed: sign leaves it, and reports its state, as it's the one to share.
    `status` completes the store's own proof."""
    vector = (VECTORS / "works" / f"paper.txt.{ORCID}.cove").read_bytes()
    paper = tmp_path / "paper.txt"
    paper.write_bytes((VECTORS / "works" / "paper.txt").read_bytes())
    folder = store(tmp_path) / file_sha256(paper)
    folder.mkdir(parents=True)
    (folder / f"paper.txt.{ORCID}.cove").write_bytes(unconfirmed(vector))
    (tmp_path / f"paper.txt.{ORCID}.cove").write_bytes(vector)
    result = sign(paper)
    assert result.exit_code == 0, result.output
    assert "The timestamp is finalized: ready to share and to publish." in result.output
    assert f"{tmp_path / f'paper.txt.{ORCID}.cove'} is already there." in result.output
    assert (tmp_path / f"paper.txt.{ORCID}.cove").read_bytes() == vector
    assert (folder / f"paper.txt.{ORCID}.cove").read_bytes() == unconfirmed(vector)


def test_interrupted_stamping_leaves_a_work_status_finds(
    signer: dict[str, str | None], paper: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted(data: bytes, calendars: Sequence[str] | None = None) -> bytes:
        raise KeyboardInterrupt  # Ctrl-C while the calendars are being asked

    monkeypatch.setattr(config, "stamp", interrupted)
    sign(paper)
    (work,) = works.works(tmp_path / ".sciencecove")
    assert work.paths == (str(paper.absolute()),)
    assert (work.folder / f"paper.pdf.{ORCID}.cove").exists()  # signed, to be stamped later


def test_paths_are_recorded_as_given(
    signer: dict[str, str | None], paper: Path, tmp_path: Path
) -> None:
    """Through a symlinked folder, the .cove file goes next to the path given, so that's
    where `status` must look for it."""
    link = tmp_path / "link"
    link.symlink_to(paper.parent, target_is_directory=True)
    assert sign(link / "paper.pdf").exit_code == 0
    work = works.read_work(store(tmp_path) / file_sha256(paper))
    assert work is not None
    assert work.paths == (str(link / "paper.pdf"),)


def test_list_shortens_only_paths_in_the_home_folder(
    signer: dict[str, str | None], tmp_path: Path
) -> None:
    folder = store(tmp_path) / ("e" * 64)
    folder.mkdir(parents=True)
    near_miss = f"{tmp_path}x/paper.pdf"  # starts with the home folder's path, but isn't in it
    works.write_work(works.Work(folder, "paper.pdf", "2026-12-10T00:00:00Z", (near_miss,)))
    assert CliRunner().invoke(app, ["list"]).output.splitlines()[0] == near_miss


def test_wait_until_finalized(
    signer: dict[str, str | None],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    unconfirmed: Callable[[bytes], bytes],
) -> None:
    """--wait asks the calendars until the timestamp is finalized, then updates the copy
    next to the file too."""
    paper, folder, vector = _signed_vector(tmp_path)
    (folder / f"paper.txt.{ORCID}.cove").write_bytes(unconfirmed(vector))
    asked: list[bytes] = []

    def confirmed_on_the_third_ask(proof: bytes) -> bytes:
        asked.append(proof)
        return parse_cove(vector).proof or b"" if len(asked) >= 3 else proof

    def no_waiting(seconds: float) -> None:
        pass

    monkeypatch.setattr(config, "upgrade", confirmed_on_the_third_ask)
    monkeypatch.setattr(scicove.cli.time, "sleep", no_waiting)
    result = sign(paper, "--wait")
    assert result.exit_code == 0, result.output
    beside = tmp_path / f"paper.txt.{ORCID}.cove"
    assert result.output.endswith(
        f"Waiting for the timestamp to finalize, usually within a few hours (Ctrl-C stops"
        f" waiting; `sci-cove status` finishes it later)...\nWrote {beside}.\n"
        "The timestamp is finalized: ready to share and to publish.\n"
    )
    assert beside.read_bytes() == vector


def test_ctrl_c_stops_waiting(
    signer: dict[str, str | None], paper: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The file is signed all the same: the advice for a pending timestamp and exit 0, not
    "Aborted." and 1 (not signed)."""

    def ctrl_c(seconds: float) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(scicove.cli.time, "sleep", ctrl_c)
    result = sign(paper, "--wait")
    assert result.exit_code == 0, result.output
    assert "...\nStopped waiting.\nThe .cove file can be shared right away" in result.output


def test_wait_says_if_it_cant_update_the_copy_next_to_the_file(
    signer: dict[str, str | None],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    unconfirmed: Callable[[bytes], bytes],
) -> None:
    """Finalized in the store, but the pending .cove file next to the file can't be
    replaced: sign says so, rather than leave the pending one looking finished."""
    paper, folder, vector = _signed_vector(tmp_path)
    (folder / f"paper.txt.{ORCID}.cove").write_bytes(unconfirmed(vector))
    beside = tmp_path / f"paper.txt.{ORCID}.cove"
    beside.write_bytes(unconfirmed(vector))
    write = config.write_atomic

    def read_only_beside(path: Path, data: bytes) -> None:
        if path == beside:
            raise PermissionError(13, "Permission denied")
        write(path, data)

    def finalized(proof: bytes) -> bytes:
        return parse_cove(vector).proof or b""

    def no_waiting(seconds: float) -> None:
        pass

    monkeypatch.setattr(config, "write_atomic", read_only_beside)
    monkeypatch.setattr(config, "upgrade", finalized)
    monkeypatch.setattr(scicove.cli.time, "sleep", no_waiting)
    result = sign(paper, "--wait")
    assert result.exit_code == 0, result.output
    assert f"Couldn't write {beside} (Permission denied); it's in {folder}." in result.output
    assert beside.read_bytes() == unconfirmed(vector)


def test_signing_asks_the_calendars_only_to_stamp(
    signer: dict[str, str | None],
    paper: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    unconfirmed: Callable[[bytes], bytes],
) -> None:
    """Finishing proofs is `status`'s job: `sign` stamps a new work, and leaves pending
    proofs as they are, its own and other works'."""
    _, folder, vector = _signed_vector(tmp_path)
    (folder / f"paper.txt.{ORCID}.cove").write_bytes(unconfirmed(vector))
    works.write_work(works.Work(folder, "paper.txt", "2026-12-10T00:00:00Z", ()))
    asked: list[bytes] = []

    def calendars(proof: bytes) -> bytes:
        asked.append(proof)
        return proof

    monkeypatch.setattr(config, "upgrade", calendars)
    assert sign(paper).exit_code == 0  # a new work
    assert sign(paper).exit_code == 0  # already signed, still pending
    assert asked == []


# --- replace-key --------------------------------------------------------------------------


def replace_key(*args: str):  # -> click.testing.Result
    return CliRunner().invoke(app, ["replace-key", "--new-key", "--no-passphrase", *args])


def keys(tmp_path: Path) -> tuple[Key, ...]:
    return config.key_history(tmp_path / ".sciencecove")


def paste_bio(signer: dict[str, str | None], tmp_path: Path) -> None:
    """Update the stand-in ORCID bio as `sci-cove orcid` says."""
    signer.clear()
    signer.update({fingerprint(k.public_key): k.replaced for k in keys(tmp_path)})


def signed_with(path: Path) -> str:
    return fingerprint(signature_public_key(parse_cove(path.read_bytes()).signature))


def test_replace_key(signer: dict[str, str | None], paper: Path, tmp_path: Path) -> None:
    (old,) = keys(tmp_path)
    assert sign(paper).exit_code == 0  # pending, and signed just now: too late to count
    result = replace_key("--yes")
    assert result.exit_code == 0, result.output
    new, replaced = keys(tmp_path)
    assert replaced == replace(old, replaced=new.adopted)
    root = tmp_path / ".sciencecove"
    assert config.load(root) == config.Config(ORCID, config.key_folder(root, new.adopted) / "key")
    assert not (config.key_folder(root, old.adopted) / config.REPLACED).exists()  # derived
    assert gen_bio_key_text([new, replaced]) in result.output
    assert "Keep every key's line" in result.output
    assert "may not count once it's replaced" in result.output  # the warning
    command = f"  sci-cove sign {scicove.cli._for_shell(str(paper.absolute()))}"  # pyright: ignore[reportPrivateUsage]
    assert command in result.output
    assert "Timestamp    pending" in result.output

    # Until the bio lists the new key, sign refuses; then it signs the work again.
    assert "doesn't list your key" in str(sign(paper).exception)
    paste_bio(signer, tmp_path)
    again = sign(paper)
    assert again.exit_code == 0, again.output
    assert again.output.startswith("Signed ")
    assert signed_with(paper.parent / f"paper.pdf.{ORCID}.cove") == fingerprint(new.public_key)
    assert "Already signed" in sign(paper).output


def test_replace_key_since(signer: dict[str, str | None], tmp_path: Path) -> None:
    result = replace_key("--since", "2026-12-01", "-y")
    assert result.exit_code == 0, result.output
    assert "replaced 2026-12-01T00:00:00Z" in result.output
    _, old = keys(tmp_path)
    assert old.replaced == "2026-12-01T00:00:00Z"
    folder = config.key_folder(tmp_path / ".sciencecove", old.adopted)
    assert (folder / config.REPLACED).read_text() == "2026-12-01T00:00:00Z\n"


@pytest.mark.parametrize(
    ("since", "replaced"),
    [
        ("2026-12-01T09:30:00Z", "2026-12-01T09:30:00Z"),
        ("2026-12-01T10:30:00+01:00", "2026-12-01T09:30:00Z"),
        ("2026-12-01T09:30:00.900Z", "2026-12-01T09:30:00Z"),  # earlier, not later
    ],
)
def test_replace_key_since_times(
    signer: dict[str, str | None], tmp_path: Path, since: str, replaced: str
) -> None:
    assert replace_key("--since", since, "-y").exit_code == 0
    assert keys(tmp_path)[1].replaced == replaced


@pytest.mark.parametrize(
    ("since", "message"),
    [
        ("2026-12-01T09:30:00", "isn't a date or a UTC time"),  # which time zone?
        ("last week", "isn't a date or a UTC time"),
        ("2999-01-01", "is in the future"),
    ],
)
def test_replace_key_refuses_a_bad_since(
    signer: dict[str, str | None], tmp_path: Path, since: str, message: str
) -> None:
    result = replace_key("--since", since, "-y")
    assert message in str(result.exception)
    assert len(keys(tmp_path)) == 1


def test_replace_key_refuses_a_key_used_before(
    signer: dict[str, str | None], tmp_path: Path
) -> None:
    (old,) = keys(tmp_path)
    current = config.key_folder(tmp_path / ".sciencecove", old.adopted) / "key"
    result = CliRunner().invoke(app, ["replace-key", "--key", str(current), "-y"])
    assert "a key you've used before" in str(result.exception)
    assert len(keys(tmp_path)) == 1


def test_replace_key_before_init(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COVE_DATA_DIR", str(tmp_path / ".sciencecove"))
    assert "run `sci-cove init`" in str(replace_key("-y").exception)


def test_replace_key_asks_first(signer: dict[str, str | None], paper: Path, tmp_path: Path) -> None:
    assert sign(paper).exit_code == 0
    result = CliRunner().invoke(app, ["replace-key", "--new-key", "--no-passphrase"], input="\n")
    assert result.exit_code == 1  # the default is no, as a work may not count
    assert "Replace your key? [y/N]" in result.output
    assert len(keys(tmp_path)) == 1


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shells")
def test_paths_to_sign_again_paste_into_a_shell(tmp_path: Path) -> None:
    home = Path.home()
    assert scicove.cli._for_shell(str(home / "my papers" / "a.pdf")) == str(  # pyright: ignore[reportPrivateUsage]
        Path("~", "'my papers") / "a.pdf'"
    )
    assert scicove.cli._for_shell(str(tmp_path / "a.pdf")) == str(tmp_path / "a.pdf")  # pyright: ignore[reportPrivateUsage]


def test_init_points_to_replace_key(signer: dict[str, str | None]) -> None:
    result = CliRunner().invoke(app, ["init", "--new-key", "--no-passphrase", "-y"])
    assert "run `sci-cove replace-key`" in str(result.exception)


def test_a_pending_signature_from_well_before_the_replacement_is_kept(
    signer: dict[str, str | None], paper: Path, tmp_path: Path
) -> None:
    """Its block may well be in time: signing again would lose that date."""
    assert sign(paper).exit_code == 0
    folder = store(tmp_path) / file_sha256(paper)
    work = works.read_work(folder)
    assert work is not None
    works.write_work(replace(work, signed="2026-12-01T08:00:00Z"))  # days ago
    result = replace_key("-y")
    assert result.exit_code == 0, result.output
    assert "may not count once it's replaced" in result.output  # pending: warned about
    assert "sign these works again" not in result.output  # but not known to be too late
    assert "`sci-cove status` finalizes the other timestamps" in result.output
    paste_bio(signer, tmp_path)
    assert "Already signed on 2026-12-01" in sign(paper).output


def test_a_never_stamped_signature_by_a_replaced_key_is_signed_again(
    signer: dict[str, str | None], paper: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """However long ago it was signed, a timestamp now would date it too late. `status`,
    which `replace-key` says to run, leaves it unstamped and says to sign it again."""
    monkeypatch.setattr(config, "stamp", timestamps.stamp)  # no calendars: not stamped
    assert sign(paper).exit_code == 3
    folder = store(tmp_path) / file_sha256(paper)
    work = works.read_work(folder)
    assert work is not None
    works.write_work(replace(work, signed="2026-12-01T08:00:00Z"))
    assert replace_key("-y").exit_code == 0
    paste_bio(signer, tmp_path)

    def listed(orcid: str) -> dict[str, str | None]:
        return signer

    monkeypatch.setattr(scicove.cli, "fetch_listed_keys", listed)
    monkeypatch.setattr(config, "stamp", pending_proof)  # the calendars are back
    status = CliRunner().invoke(app, ["status"])
    assert status.exit_code == 1, status.output
    assert "was signed with a replaced key, too late to count" in status.output
    (stored,) = folder.glob("*.cove")
    assert parse_cove(stored.read_bytes()).proof is None  # not stamped too late

    assert sign(paper).output.startswith("Signed ")
    (new, _) = keys(tmp_path)
    assert signed_with(paper.parent / f"paper.pdf.{ORCID}.cove") == fingerprint(new.public_key)


def test_status_and_list_name_works_to_sign_again(
    signer: dict[str, str | None], paper: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert sign(paper).exit_code == 0
    assert replace_key("-y").exit_code == 0
    paste_bio(signer, tmp_path)

    def listed(orcid: str) -> dict[str, str | None]:
        return signer

    monkeypatch.setattr(scicove.cli, "fetch_listed_keys", listed)
    status = CliRunner().invoke(app, ["status"])
    assert status.exit_code == 1, status.output
    assert "ORCID bio    lists your keys correctly" in status.output
    shown = Path("~", "papers", "back-to-bits", "paper.pdf")
    assert f"PROBLEM: {shown} was signed with a replaced key, too late to count" in status.output
    listing = CliRunner().invoke(app, ["list"]).output
    assert "signed with a replaced key, too late to count: sign it again" in listing

    assert sign(paper).exit_code == 0  # signed again: nothing left to fix
    assert "replaced key" not in CliRunner().invoke(app, ["status"]).output
