import os
import shutil
from pathlib import Path

import pytest

import scicove.find
from scicove.find import find
from scicove.records import file_sha256

VECTORS = Path(__file__).parent / "vectors"
WORKS = VECTORS / "works"
ORCID = "0000-0002-1825-0097"


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    """A copy of the test works: paper.txt and review.txt, each with its .cove file."""
    shutil.copytree(WORKS, tmp_path / "works")
    return tmp_path / "works"


def pairs(paths: list[Path]) -> list[tuple[str, str]]:
    return [(p.work.name, p.cove.name) for p in find(paths).pairs]


def test_a_work_finds_its_cove_file(folder: Path) -> None:
    found = find([folder / "paper.txt"])
    assert [(p.work, p.cove) for p in found.pairs] == [
        (folder / "paper.txt", folder / f"paper.txt.{ORCID}.cove")
    ]
    assert found.pairs[0].work_sha256 == file_sha256(folder / "paper.txt")
    assert found.problems == ()


def test_a_renamed_work_is_found_by_content(folder: Path) -> None:
    (folder / "paper.txt").rename(folder / "paper (1).txt")
    assert pairs([folder / "paper (1).txt"]) == [("paper (1).txt", f"paper.txt.{ORCID}.cove")]


def test_a_cove_file_named_for_a_changed_work_is_still_checked(folder: Path) -> None:
    (folder / "paper.txt").write_text("edited after signing\n")  # verify then reports invalid
    assert pairs([folder / "paper.txt"]) == [("paper.txt", f"paper.txt.{ORCID}.cove")]


def test_a_cove_file_finds_its_work(folder: Path) -> None:
    assert pairs([folder / f"review.txt.{ORCID}.cove"]) == [
        ("review.txt", f"review.txt.{ORCID}.cove")
    ]


def test_a_cove_file_finds_a_renamed_work_given_with_it(folder: Path, tmp_path: Path) -> None:
    elsewhere = tmp_path / "downloads"
    elsewhere.mkdir()
    (folder / "paper.txt").rename(elsewhere / "download.txt")
    cove = folder / f"paper.txt.{ORCID}.cove"
    assert pairs([cove, elsewhere / "download.txt"]) == [("download.txt", cove.name)]
    found = find([cove])
    assert found.pairs == ()
    assert found.problems == (f"Can't find the work for {cove}; give its path as well.",)


def test_a_folder(folder: Path) -> None:
    (folder / ".DS_Store").write_text("ignored")
    (folder / "unsigned.txt").write_text("no .cove file: skipped")
    found = find([folder])
    assert [(p.work.name, p.cove.name) for p in found.pairs] == [
        ("paper.txt", f"paper.txt.{ORCID}.cove"),
        ("review.txt", f"review.txt.{ORCID}.cove"),
    ]
    assert found.problems == ()


def test_hidden_works(folder: Path) -> None:
    """e.g. .zenodo.json, whose .cove file is hidden too; but not macOS's ._ metadata files."""
    (folder / "paper.txt").rename(folder / ".paper.txt")
    (folder / f"paper.txt.{ORCID}.cove").rename(folder / f".paper.txt.{ORCID}.cove")
    (folder / f"._review.txt.{ORCID}.cove").write_bytes(b"macOS metadata, not a .cove file")
    hidden = (".paper.txt", f".paper.txt.{ORCID}.cove")
    assert pairs([folder / ".paper.txt"]) == [hidden]
    found = find([folder])
    assert [(p.work.name, p.cove.name) for p in found.pairs] == [
        hidden,
        ("review.txt", f"review.txt.{ORCID}.cove"),
    ]
    assert found.problems == ()


def test_each_pair_once(folder: Path) -> None:
    paths = [folder, folder / "paper.txt", folder / f"paper.txt.{ORCID}.cove"]
    assert len(find(paths).pairs) == 2


def test_nothing_to_check(folder: Path, tmp_path: Path) -> None:
    (folder / "unsigned.txt").write_text("no .cove file")
    empty = tmp_path / "empty"
    empty.mkdir()
    found = find([folder / "unsigned.txt", empty])
    assert found.pairs == ()
    assert found.problems == (
        f"No .cove files in {empty}.",
        f"No .cove files found for {folder / 'unsigned.txt'}.",
    )


def test_a_folder_never_reads_other_files(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Not even when a .cove file there has no work: one stray .cove file in a large
    Downloads folder must not mean reading everything in it."""
    (folder / "dataset.bin").write_bytes(b"large and unsigned")
    (folder / "paper.txt").rename(folder / "renamed.txt")
    hashed: list[str] = []

    def sha256(path: Path) -> str:
        hashed.append(path.name)
        return file_sha256(path)

    monkeypatch.setattr("scicove.find.file_sha256", sha256)
    find([folder])
    assert hashed == ["review.txt"]  # only the work a .cove file names


def test_a_folder_matches_by_name_only(folder: Path) -> None:
    """A renamed work in a folder isn't searched for: that would mean reading every file
    there. Naming it as well finds it by content."""
    (folder / "paper.txt").rename(folder / "paper (1).txt")
    cove = folder / f"paper.txt.{ORCID}.cove"
    found = find([folder])
    assert [p.cove.name for p in found.pairs] == [f"review.txt.{ORCID}.cove"]
    assert found.problems == (f"Can't find the work for {cove}; give its path as well.",)
    assert ("paper (1).txt", cove.name) in pairs([folder, folder / "paper (1).txt"])


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs Unix, not root")
def test_an_unreadable_work_is_a_problem_not_a_crash(folder: Path) -> None:
    (folder / "locked.bin").write_bytes(b"never read: no .cove file names it")
    (folder / "locked.bin").chmod(0)
    (folder / "paper.txt").chmod(0)
    try:
        found = find([folder])
    finally:
        (folder / "locked.bin").chmod(0o644)
        (folder / "paper.txt").chmod(0o644)
    assert [p.work.name for p in found.pairs] == ["review.txt"]
    assert found.problems == (f"Can't read {folder / 'paper.txt'}: Permission denied.",)


def test_a_key_statement_is_not_a_work(tmp_path: Path) -> None:
    keys = next((VECTORS / "keys").iterdir())
    statement = keys / "key-statement.cove"
    assert find([keys]).problems == (
        f"{statement} is a key statement, not a .cove file for a work.",
    )


def test_a_cove_file_for_nothing(folder: Path) -> None:
    junk = folder / "junk.cove"
    junk.write_text("not a .cove file")
    assert find([junk]).problems == (f"{junk} isn't a .cove file for a work.",)


def test_repeated_paths_count_once(folder: Path) -> None:
    junk = folder / "junk.cove"
    junk.write_text("not a .cove file")
    found = find([folder, junk, folder / "." / "junk.cove", folder])
    assert len(found.pairs) == 2
    assert found.problems == (f"{junk} isn't a .cove file for a work.",)


def test_a_large_folder_is_listed_once(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for i in range(200):
        (folder / f"data{i}.csv").write_text("unsigned")
    listed: list[Path] = []
    real = scicove.find._coves_in  # pyright: ignore[reportPrivateUsage]

    def coves_in(path: Path) -> list[Path]:
        listed.append(path)
        return real(path)

    monkeypatch.setattr(scicove.find, "_coves_in", coves_in)
    assert len(find([folder]).pairs) == 2
    assert len(listed) == 1


def test_paths_keep_their_spelling(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(folder.parent)
    (pair,) = find([Path("works/paper.txt")]).pairs
    assert (pair.work, pair.cove) == (
        Path("works/paper.txt"),
        Path(f"works/paper.txt.{ORCID}.cove"),
    )


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs Unix, not root")
def test_an_unreadable_cove_file_says_so(folder: Path) -> None:
    locked = folder / "other.cove"
    locked.write_text("x")
    locked.chmod(0)
    try:
        found = find([folder])
    finally:
        locked.chmod(0o644)
    assert found.problems == (f"Can't read {locked}.",)


def test_a_huge_cove_file_is_not_read(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    huge = folder / "huge.cove"
    huge.write_bytes(b"x" * (scicove.find.MAX_COVE_BYTES + 1))

    def no_reading(self: Path) -> bytes:
        raise AssertionError(f"read {self}")

    monkeypatch.setattr(Path, "read_bytes", no_reading)
    assert find([huge]).problems == (f"{huge} isn't a .cove file for a work.",)
