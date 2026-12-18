# The opentimestamps library has no type hints, so pyright can't check its types here.
# pyright: reportMissingTypeStubs=false, reportUnknownMemberType=false
# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false

from collections.abc import Callable
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from scicove import sshsig
from scicove.cove import Cove, make_cove, parse_cove
from scicove.errors import ScienceCoveError
from scicove.keys import fingerprint
from scicove.orcid import UNREADABLE
from scicove.records import file_sha256
from scicove.signing import signature_public_key
from scicove.timestamps import Block, Confirmation
from scicove.verify import Bio, Check, Needs, Outcome, Report, Result, needs, signer, verify

VECTORS = Path(__file__).parent / "vectors"
WORKS = VECTORS / "works"
ORCID = "0000-0002-1825-0097"
# A test-only paper signed with an Ed25519 key, and a review of it with a post-quantum key.
PAPER, REVIEW = WORKS / "paper.txt", WORKS / "review.txt"
PAPER_COVE = (WORKS / f"paper.txt.{ORCID}.cove").read_bytes()
REVIEW_COVE = (WORKS / f"review.txt.{ORCID}.cove").read_bytes()


def key_of(cove: bytes) -> str:
    return fingerprint(signature_public_key(parse_cove(cove).signature))


BIO = Bio({key_of(PAPER_COVE): None, key_of(REVIEW_COVE): None}, "Josiah Carberry")


def check(report: Report, name: str) -> Check:
    (found,) = [c for c in report.checks if c.name == name]
    return found


def test_needs() -> None:
    assert needs(PAPER_COVE).orcid == ORCID
    assert needs(b"junk") == Needs(None, ())


def test_every_check_reports_its_evidence() -> None:
    report = verify(file_sha256(PAPER), PAPER_COVE, BIO, {})
    assert [c.name for c in report.checks] == ["file", "signature", "key", "timestamp"]
    file = check(report, "file")
    assert file.outcome == Outcome.PASS
    assert file.summary == f"The file matches the record (SHA-256 {file_sha256(PAPER)[:12]}…)."
    signature = check(report, "signature")
    assert signature.outcome == Outcome.PASS
    short_key = key_of(PAPER_COVE).removeprefix("SHA256:")[:12]
    assert signature.summary == f"Valid signature by ssh-ed25519 key {short_key}…"
    key = check(report, "key")
    assert key.outcome == Outcome.PASS
    assert key.summary == f'Listed as active in the ORCID bio of {ORCID} "Josiah Carberry".'


def test_a_reply_by_a_post_quantum_key() -> None:
    report = verify(file_sha256(REVIEW), REVIEW_COVE, BIO, {})
    assert check(report, "signature").outcome == Outcome.PASS
    assert any("Post-quantum" in d for d in check(report, "signature").details)
    replies = f"Replies to the file with SHA-256 {file_sha256(PAPER)[:12]}…"
    assert replies in check(report, "file").details


def test_hints_are_shown_never_checked() -> None:
    """What the signer says (e.g. DOIs) goes with the file check's evidence, and no hint,
    known or not, well-formed or not, makes the file check fail."""
    paper = parse_cove(PAPER_COVE)
    hints = b"content-doi: 10.5281/zenodo.123\nin-reply-to-doi: Not a DOI\nzz-future: x y\n"
    report = verify(
        file_sha256(PAPER), make_cove(Cove(paper.statement + hints, paper.signature)), BIO, {}
    )
    file = check(report, "file")
    assert file.outcome == Outcome.PASS
    assert file.details == (
        "The signer says content-doi: 10.5281/zenodo.123 (not checked).",
        "The signer gives in-reply-to-doi Not a DOI, which isn't a valid DOI (ignored).",
        "Unrecognised hint zz-future: x y (ignored; a newer sci-cove may know it).",
    )
    assert report.record is not None
    assert report.record.hint("content-doi") == "10.5281/zenodo.123"
    assert check(report, "signature").outcome == Outcome.FAIL  # the record was changed


def test_a_newer_record_version_is_unreadable_not_invalid() -> None:
    paper = parse_cove(PAPER_COVE)
    newer = paper.statement.replace(b"record: 1", b"record: 2")
    report = verify(file_sha256(PAPER), make_cove(Cove(newer, paper.signature)), BIO, {})
    assert report.result == Result.UNKNOWN
    assert report.newer
    assert check(report, "file").outcome == Outcome.UNKNOWN
    assert "version 2 record" in check(report, "file").summary
    assert not verify(file_sha256(PAPER), PAPER_COVE, BIO, {}).newer


def test_pending_until_confirmed(unconfirmed: Callable[[bytes], bytes]) -> None:
    report = verify(file_sha256(PAPER), unconfirmed(PAPER_COVE), BIO, {})
    timestamp = check(report, "timestamp")
    assert timestamp.outcome == Outcome.PENDING
    assert report.result == Result.PENDING
    assert timestamp.summary == "Pending. Not confirmed yet, usually takes a few hours."
    assert timestamp.details == (
        "Waiting on calendars: alice.btc.calendar.opentimestamps.org, "
        "bob.btc.calendar.opentimestamps.org.",
    )


def test_not_timestamped_yet() -> None:
    parsed = parse_cove(PAPER_COVE)
    unstamped = make_cove(Cove(parsed.statement, parsed.signature))
    report = verify(file_sha256(PAPER), unstamped, BIO, {})
    assert check(report, "timestamp").summary == "Not timestamped yet."
    assert report.result == Result.PENDING


def test_a_different_file() -> None:
    report = verify(file_sha256(REVIEW), PAPER_COVE, BIO, {})
    assert check(report, "file").outcome == Outcome.FAIL
    assert report.result == Result.INVALID


def test_a_signature_from_another_record() -> None:
    paper, review = parse_cove(PAPER_COVE), parse_cove(REVIEW_COVE)
    swapped = make_cove(Cove(paper.statement, review.signature, paper.proof))
    report = verify(file_sha256(PAPER), swapped, BIO, {})
    assert check(report, "signature").outcome == Outcome.FAIL
    assert check(report, "timestamp").outcome == Outcome.FAIL  # stamped with the old signature
    assert report.result == Result.INVALID


def test_a_proof_of_something_else() -> None:
    paper = parse_cove(PAPER_COVE)
    other = (VECTORS / "confirmed.ots").read_bytes()
    report = verify(file_sha256(PAPER), make_cove(replace(paper, proof=other)), BIO, {})
    assert check(report, "timestamp").outcome == Outcome.FAIL
    assert "for something else" in check(report, "timestamp").summary


def test_key_not_in_the_bio() -> None:
    report = verify(file_sha256(PAPER), PAPER_COVE, Bio({}, "Josiah Carberry"), {})
    assert check(report, "key").outcome == Outcome.FAIL
    assert report.result == Result.INVALID


def test_an_orcid_record_with_a_problem_says_so() -> None:
    gone = Bio({}, problem=f"ORCID record {ORCID} is deactivated")
    report = verify(file_sha256(PAPER), PAPER_COVE, gone, {})
    assert check(report, "key").summary == f"Not listed: ORCID record {ORCID} is deactivated."
    assert report.result == Result.INVALID


def test_orcid_unreachable_is_not_invalid() -> None:
    report = verify(file_sha256(PAPER), PAPER_COVE, None, {})
    assert check(report, "key").outcome == Outcome.UNKNOWN
    assert report.result == Result.UNKNOWN


def test_ml_dsa_unavailable_is_not_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(data: bytes, signature: bytes, namespace: str, public_key: str) -> bool:
        raise ScienceCoveError("can't check ML-DSA signatures here")

    monkeypatch.setattr(sshsig, "verify", unavailable)
    report = verify(file_sha256(REVIEW), REVIEW_COVE, BIO, {})
    assert check(report, "signature").outcome == Outcome.UNKNOWN
    assert report.result == Result.UNKNOWN


@pytest.mark.parametrize(
    "cove",
    [b"junk", next((VECTORS / "keys").glob("*/key-statement.cove")).read_bytes()],
    ids=["not a .cove file", "a key statement, not a work"],
)
def test_unreadable(cove: bytes) -> None:
    report = verify(file_sha256(PAPER), cove, BIO, {})
    assert [c.outcome for c in report.checks] == [Outcome.FAIL] + [Outcome.SKIPPED] * 3
    assert (report.record, report.public_key, report.block) == (None, None, None)
    assert report.result == Result.INVALID


def confirmed(recorded_blocks: dict[int, Block]) -> tuple[Block, dict[int, Block | None]]:
    """The paper's earliest block, and the blocks its proof names, from recorded headers."""
    heights = needs(PAPER_COVE).blocks
    if not heights or any(h not in recorded_blocks for h in heights):
        pytest.skip("the paper vector isn't confirmed in Bitcoin, or its block isn't recorded")
    blocks: dict[int, Block | None] = {h: recorded_blocks[h] for h in heights}
    return min((recorded_blocks[h] for h in heights), key=lambda b: b.time), blocks


def test_valid(recorded_blocks: dict[int, Block]) -> None:
    first, blocks = confirmed(recorded_blocks)
    report = verify(file_sha256(PAPER), PAPER_COVE, BIO, blocks)
    assert report.result == Result.VALID
    timestamp = check(report, "timestamp")
    assert timestamp.summary == (
        "Timestamped at 2026-12-10 00:08 UTC (± 2 h), while the key was active."
    )
    assert first.height == 979483
    assert report.block == first  # the facts, for programs
    assert report.public_key is not None
    assert fingerprint(report.public_key) == key_of(PAPER_COVE)
    assert report.record is not None
    assert report.record.content_sha256 == file_sha256(PAPER)
    assert any("header from mempool.space and blockstream.info" in d for d in timestamp.details)


@pytest.mark.parametrize(
    ("replaced_after", "outcome", "result"),
    [
        (timedelta(hours=3), Outcome.PASS, Result.VALID),  # stamped well before
        (timedelta(hours=-3), Outcome.FAIL, Result.INVALID),  # stamped well after
        (timedelta(hours=1), Outcome.UNCERTAIN, Result.UNCERTAIN),  # too close to tell
        (timedelta(hours=-1), Outcome.UNCERTAIN, Result.UNCERTAIN),
    ],
)
def test_a_replaced_key(
    recorded_blocks: dict[int, Block], replaced_after: timedelta, outcome: Outcome, result: Result
) -> None:
    first, blocks = confirmed(recorded_blocks)
    replaced = f"{first.time + replaced_after:%Y-%m-%dT%H:%M:%SZ}"
    report = verify(file_sha256(PAPER), PAPER_COVE, Bio({key_of(PAPER_COVE): replaced}), blocks)
    assert check(report, "timestamp").outcome == outcome
    assert report.result == result


@pytest.mark.parametrize("confirm", [True, False])
def test_a_key_the_bio_is_unclear_about_is_never_valid(
    recorded_blocks: dict[int, Block], unconfirmed: Callable[[bytes], bytes], confirm: bool
) -> None:
    """e.g. a mistyped "replaced" line next to its "active" line: it may have been revoked."""
    cove = PAPER_COVE if confirm else unconfirmed(PAPER_COVE)
    _, blocks = confirmed(recorded_blocks)
    bio = Bio({key_of(PAPER_COVE): UNREADABLE}, "Josiah Carberry")
    report = verify(file_sha256(PAPER), cove, bio, blocks if confirm else {})
    key = check(report, "key")
    assert key.outcome == Outcome.UNKNOWN
    assert key.summary == (
        f'The ORCID bio of {ORCID} "Josiah Carberry" also mentions this key outside a'
        " well-formed key line, so whether and when it was replaced can't be read."
    )
    assert report.result == Result.UNKNOWN


def test_an_earlier_block_not_fetched(
    recorded_blocks: dict[int, Block], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A later block alone can't show the key was replaced first: an earlier one might not."""
    first, _ = confirmed(recorded_blocks)
    earlier = Confirmation(first.height - 5, ("alice",), None)  # in the proof, not fetched

    def found(proof: bytes, blocks: object) -> list[Confirmation]:
        return [earlier, Confirmation(first.height, (), first)]

    monkeypatch.setattr("scicove.verify.confirmations", found)
    replaced = f"{first.time - timedelta(hours=3):%Y-%m-%dT%H:%M:%SZ}"
    report = verify(file_sha256(PAPER), PAPER_COVE, Bio({key_of(PAPER_COVE): replaced}), {})
    assert check(report, "timestamp").outcome == Outcome.UNKNOWN
    assert report.result == Result.UNKNOWN


def test_blocks_not_fetched(recorded_blocks: dict[int, Block]) -> None:
    _, blocks = confirmed(recorded_blocks)
    report = verify(file_sha256(PAPER), PAPER_COVE, BIO, dict.fromkeys(blocks))
    assert check(report, "timestamp").outcome == Outcome.UNKNOWN
    assert report.result == Result.UNKNOWN


def test_the_wrong_block(recorded_blocks: dict[int, Block]) -> None:
    first, blocks = confirmed(recorded_blocks)
    other = recorded_blocks[953434]  # a real block from another proof
    wrong: dict[int, Block | None] = {**blocks, first.height: replace(other, height=first.height)}
    report = verify(file_sha256(PAPER), PAPER_COVE, BIO, wrong)
    assert check(report, "timestamp").outcome == Outcome.FAIL


IDENTITY = "0000-0002-1825-0097"


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        (None, IDENTITY),
        ("", IDENTITY),
        ("Josiah Carberry", f'{IDENTITY} "Josiah Carberry"'),
        # A name can't close its quotes early to add a second signer...
        (
            'Ada Lovelace" and 0000-0001-5000-0007 "Grace Hopper',
            f'{IDENTITY} "Ada Lovelace\\" and 0000-0001-5000-0007 \\"Grace Hopper"',
        ),
        # ...nor with a backslash that would cancel the escape...
        ('Ada\\" 0000-0001-5000-0007 "Ada', f'{IDENTITY} "Ada\\\\\\" 0000-0001-5000-0007 \\"Ada"'),
        # ...nor with characters that look like quotes.
        ("Ada\uff02 and \u201cGrace\u201d", f'{IDENTITY} "Ada\\" and \\"Grace\\""'),
        # A long name can't push the iD out of view.
        ("A" * 150, f'{IDENTITY} "{"A" * 100}…"'),
    ],
)
def test_signer_name_cannot_pass_for_more(name: str | None, shown: str) -> None:
    assert signer(IDENTITY, name) == shown
