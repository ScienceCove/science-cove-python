"""Pairing works with their .cove files, from the paths someone wants verified.

A work's .cove files sit next to it, named ``F.<ORCID>.cove``. A work named
directly is also matched by content (the record's ``content-sha256``), so a renamed copy,
such as a second download saved as ``paper (1).pdf``, still finds them. A folder is only
matched by name: other files in it are never read, so a folder of large files stays fast.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from scicove.cove import COVE_NAME, InvalidCoveError, parse_cove
from scicove.records import InvalidRecordError, file_sha256, parse_record

MAX_COVE_BYTES = 1 << 20  # a post-quantum .cove file is about 9 KB


@dataclass(frozen=True)
class Pair:
    work: Path
    cove: Path
    work_sha256: str


@dataclass(frozen=True)
class Found:
    pairs: tuple[Pair, ...]  # each (work, .cove file) once
    problems: tuple[str, ...]  # e.g. a work with no .cove files, or a file that can't be read


def find(paths: Sequence[Path]) -> Found:
    """The (work, .cove file) pairs to verify for ``paths``: works, .cove files or folders.

    - A work: the .cove files next to it, or in ``paths``, that name it or claim its content.
    - A .cove file: a work in ``paths`` it names or claims, else the work it names, next to it.
    - A folder: every .cove file directly in it, with the work it names, next to it.

    The only files read are .cove files, the works in ``paths``, and the works .cove files
    name: never the other files in a folder.
    """
    works: list[Path] = []  # given directly: reported if they have no .cove files
    coves: list[Path] = []
    problems: list[str] = []
    for path in _unique(paths):
        if path.is_dir():
            try:
                in_folder = _coves_in(path)
            except OSError as e:
                problems.append(f"Can't read {path}: {e.strerror or e}.")
                continue
            if not in_folder:
                problems.append(f"No .cove files in {path}.")
            coves += in_folder
        elif path.suffix == ".cove":
            coves.append(path)
        else:
            works.append(path)
    works, coves = _unique(works), _unique(coves)

    @cache  # each work is read at most once, and reported at most once
    def digest(work: Path) -> str | None:
        try:
            return file_sha256(work)
        except OSError as e:
            problems.append(f"Can't read {work}: {e.strerror or e}.")
            return None

    @cache  # each folder is listed once, however many works are in it
    def scan(folder: Path) -> list[Path]:
        try:
            return _coves_in(folder)
        except OSError:
            return []

    claim = cache(_claim)
    pairs: dict[tuple[Path, Path], Pair] = {}
    paired: set[Path] = set()

    def add(work: Path, cove: Path) -> None:
        sha256 = digest(work)
        if sha256 is not None:
            pairs.setdefault((work.resolve(), cove.resolve()), Pair(work, cove, sha256))
            paired.add(cove.resolve())

    for work in works:  # by name or content: these works are read anyway, to be verified
        for cove in _unique([*scan(work.parent), *coves]):
            if _names(cove, work) or (claim(cove) is not None and claim(cove) == digest(work)):
                add(work, cove)
    for cove in coves:  # the rest: the work each is named for, next to it, and nothing else
        if cove.resolve() in paired:
            continue
        work = _named_work(cove)
        if work is not None:
            add(work, cove)
        elif not _readable(cove):
            problems.append(f"Can't read {cove}.")
        elif _is_key_statement(cove):
            problems.append(f"{cove} is a key statement, not a .cove file for a work.")
        elif claim(cove) is None:
            problems.append(f"{cove} isn't a .cove file for a work.")
        else:
            problems.append(f"Can't find the work for {cove}; give its path as well.")

    asked = {work.resolve() for work, _ in pairs}
    problems += [f"No .cove files found for {w}." for w in works if w.resolve() not in asked]
    return Found(tuple(pairs.values()), tuple(problems))


def _unique(paths: Sequence[Path]) -> list[Path]:
    """``paths`` without repeats, e.g. a folder and a file in it: the first spelling kept."""
    unique: dict[Path, Path] = {}
    for path in paths:
        unique.setdefault(path.resolve(), path)
    return list(unique.values())


def _coves_in(folder: Path) -> list[Path]:
    """The .cove files directly in ``folder``, leaving out macOS's ``._`` files (another
    file's metadata, written on e.g. USB drives), but not other hidden files: the .cove file
    for ``.zenodo.json`` is ``.zenodo.json.<ORCID>.cove``. Only their names are compared
    until one matches, so a folder of many other files costs one listing."""
    return sorted(
        f
        for f in folder.iterdir()
        if f.suffix == ".cove" and not f.name.startswith("._") and f.is_file()
    )


def _names(cove: Path, work: Path) -> bool:
    """Whether ``cove`` is named for ``work`` and sits next to it."""
    match = COVE_NAME.fullmatch(cove.name)
    return (
        match is not None
        and match["work"] == work.name
        and cove.parent.resolve() == work.parent.resolve()
    )


def _named_work(cove: Path) -> Path | None:
    """The work ``cove`` is named for, if it's next to it."""
    match = COVE_NAME.fullmatch(cove.name)
    work = cove.parent / match["work"] if match else None
    return work if work and work.is_file() else None


def _readable(path: Path) -> bool:
    try:
        with path.open("rb"):
            return True
    except OSError:
        return False


def _is_key_statement(cove: Path) -> bool:
    try:
        with cove.open("rb") as file:
            return file.read(16) == b"sciencecove-key:"
    except OSError:
        return False


def _claim(cove: Path) -> str | None:
    """The SHA-256 of the work ``cove`` is for, or None if it isn't a readable work's .cove
    (including a file too large to be one, which isn't read)."""
    try:
        if cove.stat().st_size > MAX_COVE_BYTES:
            return None
        return parse_record(parse_cove(cove.read_bytes()).statement).content_sha256
    except (OSError, InvalidCoveError, InvalidRecordError):
        return None
