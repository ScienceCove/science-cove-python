from collections.abc import Callable
from pathlib import Path

import pytest

from scicove import works
from scicove.cove import Cove, make_cove, parse_cove
from scicove.errors import ScienceCoveError
from scicove.keys import fingerprint
from scicove.records import file_sha256
from scicove.signing import signature_public_key

VECTORS = Path(__file__).parent / "vectors"
PAPER_COVE = (VECTORS / "works" / "paper.txt.0000-0002-1825-0097.cove").read_bytes()
PAPER_KEY = fingerprint(signature_public_key(parse_cove(PAPER_COVE).signature))


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return tmp_path / ".sciencecove"


@pytest.fixture
def calendars_have_nothing_new(monkeypatch: pytest.MonkeyPatch) -> None:
    def upgrade(proof: bytes) -> bytes:
        return proof

    monkeypatch.setattr("scicove.config.upgrade", upgrade)


def test_store_copies_and_hashes(root: Path, tmp_path: Path) -> None:
    work = tmp_path / "paper.pdf"
    work.write_bytes(b"the paper")
    folder = works.store(root, work, file_sha256(work))
    assert folder == root / "works" / file_sha256(work)
    assert (folder / "copy" / "paper.pdf").read_bytes() == b"the paper"
    assert [p.name for p in (root / "works").iterdir()] == [folder.name]  # nothing left over


def test_store_twice_keeps_one_copy(root: Path, tmp_path: Path) -> None:
    (tmp_path / "a.pdf").write_bytes(b"same bytes")
    (tmp_path / "b.pdf").write_bytes(b"same bytes")
    first = works.store(root, tmp_path / "a.pdf", file_sha256(tmp_path / "a.pdf"))
    second = works.store(root, tmp_path / "b.pdf", file_sha256(tmp_path / "b.pdf"))
    assert first == second
    assert [p.name for p in (first / "copy").iterdir()] == ["a.pdf"]
    assert len(list((root / "works").iterdir())) == 1


def test_a_file_that_changed_is_not_stored(root: Path, tmp_path: Path) -> None:
    work = tmp_path / "paper.pdf"
    work.write_bytes(b"edited after hashing")
    with pytest.raises(ScienceCoveError, match="changed while being signed"):
        works.store(root, work, "0" * 64)
    assert list((root / "works").iterdir()) == []  # the temporary copy is gone


def test_large_works_are_not_copied(
    root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COVE_MAX_COPY_MB", "0")
    work = tmp_path / "data.bin"
    work.write_bytes(b"too big to copy")
    folder = works.store(root, work, file_sha256(work))
    assert list(folder.iterdir()) == []
    assert not works.Work(folder, "data.bin", "2026-12-10T00:00:00Z", ()).copied


@pytest.mark.parametrize("value", ["lots", "-1", "1.5"])
def test_a_bad_copy_limit(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("COVE_MAX_COPY_MB", value)
    with pytest.raises(ScienceCoveError, match="COVE_MAX_COPY_MB"):
        works.max_copy_bytes()


def test_work_toml_round_trip(root: Path) -> None:
    folder = root / "works" / ("a" * 64)
    folder.mkdir(parents=True)
    work = works.Work(folder, "paper.pdf", "2026-12-10T18:00:00Z", ("/x/paper.pdf",))
    works.write_work(work)
    assert works.read_work(folder) == work
    assert works.works(root) == [work]
    (root / "works" / ".incoming-xyz").mkdir()  # an interrupted copy isn't a work
    assert works.works(root) == [work]


@pytest.mark.usefixtures("calendars_have_nothing_new")
def test_update_proofs_refreshes_only_the_same_record(root: Path, tmp_path: Path) -> None:
    """The stored .cove file's newer proof is copied next to the original only where the
    file there holds the same signed record; anything else is left alone."""
    parsed = parse_cove(PAPER_COVE)
    folder = root / "works" / ("b" * 64)
    folder.mkdir(parents=True)
    stored = folder / "paper.txt.0000-0002-1825-0097.cove"
    stored.write_bytes(PAPER_COVE)  # confirmed
    same, other = tmp_path / "same", tmp_path / "other"
    same.mkdir()
    other.mkdir()
    pending = make_cove(Cove(parsed.statement, parsed.signature))
    (same / "paper.txt.0000-0002-1825-0097.cove").write_bytes(pending)
    (other / "paper.txt.0000-0002-1825-0097.cove").write_bytes(b"someone else's file")
    paths = (str(same / "paper.txt"), str(other / "paper.txt"))
    works.write_work(works.Work(folder, "paper.txt", "2026-12-10T00:00:00Z", paths))

    assert works.update_proofs(root, PAPER_KEY) == ({stored: [979483]}, [])
    assert (same / "paper.txt.0000-0002-1825-0097.cove").read_bytes() == PAPER_COVE
    assert (other / "paper.txt.0000-0002-1825-0097.cove").read_bytes() == b"someone else's file"


@pytest.mark.usefixtures("calendars_have_nothing_new")
def test_a_copy_further_along_is_left_alone(
    root: Path, tmp_path: Path, unconfirmed: Callable[[bytes], bytes]
) -> None:
    """E.g. a confirmed .cove file brought from another machine while the store's is still
    pending: it isn't overwritten. Nor is it copied into the store, whose proof can't be
    checked against it offline and is completed by the calendars anyway."""
    folder = root / "works" / ("c" * 64)
    folder.mkdir(parents=True)
    stored = folder / "paper.txt.0000-0002-1825-0097.cove"
    stored.write_bytes(unconfirmed(PAPER_COVE))  # pending in the store
    (tmp_path / "paper.txt.0000-0002-1825-0097.cove").write_bytes(PAPER_COVE)  # confirmed
    paths = (str(tmp_path / "paper.txt"),)
    works.write_work(works.Work(folder, "paper.txt", "2026-12-10T00:00:00Z", paths))

    assert works.update_proofs(root, PAPER_KEY) == ({stored: []}, [])
    assert stored.read_bytes() == unconfirmed(PAPER_COVE)
    assert (tmp_path / "paper.txt.0000-0002-1825-0097.cove").read_bytes() == PAPER_COVE


def test_progress() -> None:
    parsed = parse_cove(PAPER_COVE)
    assert works.progress(PAPER_COVE) == 2
    assert works.progress(make_cove(Cove(parsed.statement, parsed.signature))) == 0
    assert works.progress(b"junk") == -1


def test_copied_whatever_its_name(root: Path) -> None:
    folder = root / "works" / ("d" * 64)
    folder.mkdir(parents=True)
    work = works.Work(folder, "paper.pdf", "2026-12-10T00:00:00Z", ())
    (folder / "x.0000-0002-1825-0097.cove").write_text("x")
    (folder / works.WORK_TOML).write_text("x")
    assert not work.copied
    (folder / "copy").mkdir()
    (folder / "copy" / "first-name.pdf").write_text("the copy")
    assert work.copied


def test_a_work_named_like_the_bookkeeping(root: Path, tmp_path: Path) -> None:
    """The copy has a folder of its own, so a signed file called work.toml survives."""
    work = tmp_path / works.WORK_TOML
    work.write_text("a config file someone signed")
    folder = works.store(root, work, file_sha256(work))
    works.write_work(works.Work(folder, work.name, "2026-12-10T00:00:00Z", (str(work),)))
    assert (folder / "copy" / works.WORK_TOML).read_text() == "a config file someone signed"


@pytest.mark.usefixtures("calendars_have_nothing_new")
def test_a_copy_that_cant_be_updated_is_reported(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    unconfirmed: Callable[[bytes], bytes],
) -> None:
    """A copy left behind looks like the one to share, so it's reported. A missing one isn't:
    the work may have moved, or its .cove file been removed on purpose."""
    folder = root / "works" / ("f" * 64)
    folder.mkdir(parents=True)
    stored = folder / "paper.txt.0000-0002-1825-0097.cove"
    stored.write_bytes(PAPER_COVE)  # confirmed
    behind, gone = tmp_path / "behind", tmp_path / "gone"
    behind.mkdir()
    (behind / "paper.txt.0000-0002-1825-0097.cove").write_bytes(unconfirmed(PAPER_COVE))
    paths = (str(behind / "paper.txt"), str(gone / "paper.txt"))
    works.write_work(works.Work(folder, "paper.txt", "2026-12-10T00:00:00Z", paths))

    def read_only(path: Path, data: bytes) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(works, "write_atomic", read_only)
    results, stale = works.update_proofs(root, PAPER_KEY)
    assert results == {stored: [979483]}
    assert [(s.copy, s.stored) for s in stale] == [
        (behind / "paper.txt.0000-0002-1825-0097.cove", stored)
    ]


def test_finalized_proofs_dont_ask_the_calendars(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Otherwise a calendar that's down would cost a timeout per work on every `status`."""
    folder = root / "works" / ("a" * 64)
    folder.mkdir(parents=True)
    stored = folder / "paper.txt.0000-0002-1825-0097.cove"
    stored.write_bytes(PAPER_COVE)  # finalized
    works.write_work(works.Work(folder, "paper.txt", "2026-12-10T00:00:00Z", ()))

    def unreachable(proof: bytes) -> bytes:
        raise AssertionError("the calendars were asked")

    monkeypatch.setattr("scicove.config.upgrade", unreachable)
    assert works.update_proofs(root, PAPER_KEY) == ({stored: [979483]}, [])


def test_a_never_stamped_cove_by_another_key_is_not_stamped(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A timestamp now would date it after that key was replaced: it could never count, and
    `status` and `sign` would no longer see that the work needs signing again."""
    folder = root / "works" / ("b" * 64)
    folder.mkdir(parents=True)
    parsed = parse_cove(PAPER_COVE)
    stored = folder / "paper.txt.0000-0002-1825-0097.cove"
    unstamped = make_cove(Cove(parsed.statement, parsed.signature))
    stored.write_bytes(unstamped)
    works.write_work(works.Work(folder, "paper.txt", "2026-12-10T00:00:00Z", ()))

    def stamp(data: bytes) -> bytes:
        raise AssertionError("stamped")

    monkeypatch.setattr("scicove.config.stamp", stamp)
    assert works.update_proofs(root, "SHA256:" + "A" * 43) == ({}, [])
    assert stored.read_bytes() == unstamped
