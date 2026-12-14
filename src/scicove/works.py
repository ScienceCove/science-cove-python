"""The works store: a copy of each work signed here, with its .cove files.

~/.sciencecove/works/<sha256>/
  copy/paper.pdf              the copy that was hashed and signed (unless over COVE_MAX_COPY_MB)
  paper.pdf.<ORCID>.cove      the signed record, its signature and its timestamp proof
  work.toml                   local bookkeeping: file name, when signed, the paths it was
                              signed from. Never signed or shared.

Signing a copy means the signed bytes can't change underneath the signature. A work signed
from several places is stored once, with each path in ``paths``.
"""

import hashlib
import os
import re
import shutil
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

import tomli_w

from scicove.config import update_proof, write_atomic
from scicove.cove import COVE_NAME, InvalidCoveError, cove_name, parse_cove, timestamped_data
from scicove.errors import ScienceCoveError
from scicove.keys import fingerprint
from scicove.records import file_sha256
from scicove.signing import signature_public_key
from scicove.timestamps import TimestampError, bitcoin_blocks, hash_matches

DEFAULT_MAX_COPY_MB = 500
WORK_TOML = "work.toml"
COPY = "copy"  # a folder of its own, so the work's name can't collide with work.toml
_SHA256 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Work:
    folder: Path  # works/<sha256>
    file: str  # the name it was first signed under
    signed: str  # when it was first signed here (UTC, 2026-12-10T18:00:00Z)
    paths: tuple[str, ...]  # absolute paths it was signed from

    @property
    def sha256(self) -> str:
        return self.folder.name

    @property
    def copied(self) -> bool:
        """False if it was over COVE_MAX_COPY_MB: only the original holds the bytes."""
        return (self.folder / COPY).is_dir() and any((self.folder / COPY).iterdir())


def works_dir(root: Path) -> Path:
    return root / "works"


def max_copy_bytes() -> int:
    """``COVE_MAX_COPY_MB`` (default 500) in bytes: larger works are hashed, not copied."""
    text = os.environ.get("COVE_MAX_COPY_MB", "").strip()
    try:
        megabytes = int(text) if text else DEFAULT_MAX_COPY_MB
    except ValueError:
        megabytes = -1
    if megabytes < 0:
        raise ScienceCoveError(
            f"COVE_MAX_COPY_MB must be a whole number of megabytes, not {text!r}"
        )
    return megabytes * 1024 * 1024


def store(root: Path, source: Path, expected_sha256: str) -> Path:
    """Put ``source`` in the store, returning its folder. The copy is made in a temporary
    folder and renamed into place, so a half-made copy never appears under a hash. A work
    over ``max_copy_bytes`` isn't copied. Raises ScienceCoveError if the file's SHA-256 is
    no longer ``expected_sha256``, i.e. it changed while being signed."""
    store_dir = works_dir(root)
    store_dir.mkdir(parents=True, exist_ok=True)
    folder = store_dir / expected_sha256
    if source.stat().st_size > max_copy_bytes():
        if file_sha256(source) != expected_sha256:
            raise ScienceCoveError(f"{source} changed while being signed; try again")
        folder.mkdir(exist_ok=True)
        return folder
    incoming = Path(tempfile.mkdtemp(prefix=".incoming-", dir=store_dir))
    try:
        digest = hashlib.sha256()
        (incoming / COPY).mkdir()
        with source.open("rb") as original, (incoming / COPY / source.name).open("wb") as copy:
            while chunk := original.read(1 << 20):
                digest.update(chunk)  # the hash of exactly the bytes written to the copy
                copy.write(chunk)
        if digest.hexdigest() != expected_sha256:
            raise ScienceCoveError(f"{source} changed while being signed; try again")
        if folder.is_dir():  # stored before, e.g. under another name
            shutil.rmtree(incoming)
        else:
            incoming.rename(folder)
    except BaseException:
        shutil.rmtree(incoming, ignore_errors=True)
        raise
    return folder


def read_work(folder: Path) -> Work | None:
    """The work stored in ``folder``, or None if it has no readable work.toml."""
    try:
        data = tomllib.loads((folder / WORK_TOML).read_text(encoding="utf-8"))
        return Work(folder, str(data["file"]), str(data["signed"]), tuple(map(str, data["paths"])))
    except (OSError, ValueError, KeyError, TypeError):
        return None


def write_work(work: Work) -> None:
    text = tomli_w.dumps({"file": work.file, "signed": work.signed, "paths": list(work.paths)})
    write_atomic(work.folder / WORK_TOML, text.encode())


def works(root: Path) -> list[Work]:
    """Every stored work, in no particular order."""
    store_dir = works_dir(root)
    if not store_dir.is_dir():
        return []
    found = (read_work(f) for f in store_dir.iterdir() if _SHA256.fullmatch(f.name) and f.is_dir())
    return [work for work in found if work is not None]


def progress(data: bytes) -> int:
    """How far a .cove file's timestamp has got: 2 if its proof names Bitcoin blocks, 1 if
    pending, 0 if not timestamped, -1 if the file or its proof can't be read or is for
    something else."""
    try:
        cove = parse_cove(data)
        if cove.proof is None:
            return 0
        if not hash_matches(cove.proof, timestamped_data(cove)):
            return -1
        return 2 if bitcoin_blocks(cove.proof) else 1
    except (InvalidCoveError, TimestampError):
        return -1


def claimed_blocks(data: bytes) -> list[int] | None:
    """The Bitcoin blocks a .cove file's proof claims ([] while pending), or None if it has
    no proof. Offline, so not checked. Raises InvalidCoveError or TimestampError if damaged."""
    proof = parse_cove(data).proof
    return None if proof is None else bitcoin_blocks(proof)


def same_signature(a: bytes, b: bytes) -> bool:
    """Whether two .cove files hold the same statement and signature (proofs may differ)."""
    try:
        x, y = parse_cove(a), parse_cove(b)
    except InvalidCoveError:
        return False
    return (x.statement, x.signature) == (y.statement, y.signature)


def further_along(a: bytes, b: bytes) -> bool:
    """Whether .cove file ``a`` holds the same signature as ``b`` with a timestamp further
    along, so it can replace ``b``."""
    return same_signature(a, b) and progress(a) > progress(b)


@dataclass(frozen=True)
class StaleCopy:
    """A .cove file next to a work that's behind the stored one but couldn't be updated."""

    copy: Path
    stored: Path
    error: OSError


def update_proofs(
    root: Path, current: str
) -> tuple[dict[Path, list[int] | ScienceCoveError | None], list[StaleCopy]]:
    """Stamp or upgrade every stored .cove file that isn't finalized (``update_proof``),
    and refresh its copies next to the work. For each stored .cove file: the Bitcoin
    blocks its proof claims ([] while pending), None if it couldn't be stamped yet, or the
    error if it's damaged. And the copies that couldn't be refreshed. A finalized one
    doesn't need the calendars, so a calendar that's down can't slow every run.

    One never stamped and signed with a key other than ``current`` (your current key's
    fingerprint) is left out: a timestamp now would date it after that key was replaced,
    so it could never count, and it would hide that the work needs signing again."""
    results: dict[Path, list[int] | ScienceCoveError | None] = {}
    stale: list[StaleCopy] = []
    for work in works(root):
        for cove in sorted(work.folder.glob("*.cove")):
            try:
                data = cove.read_bytes()
                if progress(data) == 2:  # finalized
                    results[cove] = claimed_blocks(data)
                elif _unstamped_by_another_key(data, current):
                    continue
                else:
                    results[cove] = update_proof(cove)
            except ScienceCoveError as e:  # damaged: e.g. InvalidCoveError, TimestampError
                results[cove] = e
                continue
            stale += _refresh_copies(work, cove)
    return results, stale


def _unstamped_by_another_key(data: bytes, current: str) -> bool:
    """Whether the .cove file ``data`` has no proof yet and was signed with a key whose
    fingerprint isn't ``current``. Raises ScienceCoveError if it's damaged."""
    cove = parse_cove(data)
    return cove.proof is None and fingerprint(signature_public_key(cove.signature)) != current


def _refresh_copies(work: Work, cove: Path) -> list[StaleCopy]:
    """Copy the stored ``cove`` over the .cove file next to each path ``work`` was signed
    from, where the stored one is ``further_along``, returning those that couldn't be
    written. Anything else there is left alone: one further along, or someone else's file.
    A missing one stays missing: the work may have moved, or its .cove file been removed
    on purpose (e.g. from a folder for anonymous review). Nothing is ever copied the other
    way: a proof's Bitcoin blocks can't be checked offline, and the store's own proof is
    completed by the same calendars anyway."""
    match = COVE_NAME.fullmatch(cove.name)
    if match is None:
        return []
    data = cove.read_bytes()
    stale: list[StaleCopy] = []
    for path in map(Path, work.paths):
        copy = path.parent / cove_name(path.name, match["orcid"])
        try:
            there = copy.read_bytes()
        except OSError:
            continue  # missing or unreadable: not known to be ours
        if further_along(data, there):
            try:
                write_atomic(copy, data)
            except OSError as e:
                stale.append(StaleCopy(copy, cove, e))
    return stale
