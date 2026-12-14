"""Where Science Cove keeps its files, and the user's settings.

~/.sciencecove/
  config.toml               orcid, and the private key to sign with
  keys/<adopted>/           one folder per key, e.g. keys/20261123T195801Z/
    key, key.pub            key or security-key handle (only if made here); public key
    key-statement.cove      statement linking the key to the ORCID iD, signed and timestamped
    replaced                when it stopped counting, if before the next key was adopted
                            (`sci-cove replace-key --since`)
"""

import contextlib
import os
import tomllib
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import tomli_w

from scicove.cove import Cove, make_cove, parse_cove, timestamped_data
from scicove.errors import ScienceCoveError
from scicove.keys import Key, read_public_key
from scicove.timestamps import TimestampError, bitcoin_blocks, hash_matches, stamp, upgrade

KEY_STATEMENT = "key-statement.cove"
REPLACED = "replaced"
_FOLDER_TIME = "%Y%m%dT%H%M%SZ"
_TIME = "%Y-%m-%dT%H:%M:%SZ"


def data_dir() -> Path:
    """``COVE_DATA_DIR`` if set, else ``~/.sciencecove``."""
    return Path(os.environ.get("COVE_DATA_DIR") or Path.home() / ".sciencecove").expanduser()


@dataclass(frozen=True)
class Config:
    orcid: str
    key: Path  # private key or security-key handle


def config_path(root: Path) -> Path:
    return root / "config.toml"


def key_folder(root: Path, adopted: str) -> Path:
    """The folder for a key adopted at ``adopted`` (e.g. 2026-11-23T19:58:01Z)."""
    folder_name = datetime.strptime(adopted, _TIME).strftime(_FOLDER_TIME)
    return root / "keys" / folder_name


def key_history(root: Path) -> tuple[Key, ...]:
    """Every key with a signed key statement, newest first. Other folders are ignored.

    A key was replaced when the next one was adopted, or earlier if its folder says so
    (``set_replaced``). The newest key is never replaced, whatever its folder says: a
    ``replaced`` file is written just before the next key's statement, so a replacement
    that didn't finish leaves the key current."""
    keys: list[Key] = []
    newer: str | None = None  # when the next newer key was adopted
    for folder, adopted in _key_folders(root):
        try:
            public_key = read_public_key(folder / "key.pub")
        except (OSError, ValueError) as e:
            raise ScienceCoveError(f"{folder} is damaged ({e}); restore key.pub") from e
        replaced = None if newer is None else min(newer, _stored_replaced(folder) or newer)
        keys.append(Key(public_key, adopted, replaced))
        newer = adopted
    return tuple(keys)


def set_replaced(folder: Path, replaced: str | None) -> None:
    """Record that the key in ``folder`` stopped counting at ``replaced`` (UTC, e.g.
    2026-12-10T09:00:00Z), earlier than the next key's adoption; None removes the record."""
    path = folder / REPLACED
    if replaced is None:
        path.unlink(missing_ok=True)
    else:
        datetime.strptime(replaced, _TIME)  # raises ValueError if it isn't a time
        write_atomic(path, f"{replaced}\n".encode())


def _stored_replaced(folder: Path) -> str | None:
    path = folder / REPLACED
    try:
        text = path.read_text(encoding="ascii").strip()
        datetime.strptime(text, _TIME)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        raise ScienceCoveError(f"{path} is damaged ({e}); fix or delete it") from e
    return text


def update_proofs(root: Path) -> dict[Path, list[int] | None]:
    """``update_proof`` for each key statement, by path."""
    return {
        folder / KEY_STATEMENT: update_proof(folder / KEY_STATEMENT)
        for folder, _ in _key_folders(root)
    }


def update_proof(path: Path) -> list[int] | None:
    """Stamp the .cove file at ``path`` if it has no proof yet, else upgrade its proof. The
    Bitcoin blocks the proof now claims ([] while pending), or None if it couldn't be
    stamped (calendars unreachable: try again later). Raises InvalidCoveError or
    TimestampError if the file or its proof is damaged."""
    cove = parse_cove(path.read_bytes())
    if cove.proof is None:
        try:
            proof = stamp(timestamped_data(cove))
        except TimestampError:
            return None
    elif hash_matches(cove.proof, timestamped_data(cove)):  # raises if damaged
        proof = upgrade(cove.proof)
    else:
        raise TimestampError(f"{path} has a proof for something else (its hash doesn't match)")
    if proof != cove.proof:
        write_atomic(path, make_cove(Cove(cove.statement, cove.signature, proof)))
    return bitcoin_blocks(proof)


def _key_folders(root: Path) -> list[tuple[Path, str]]:
    """(folder, adopted time) for each signed key folder, newest first."""
    folders: list[tuple[Path, str]] = []
    for statement in sorted((root / "keys").glob(f"*/{KEY_STATEMENT}"), reverse=True):
        try:
            adopted = datetime.strptime(statement.parent.name, _FOLDER_TIME).strftime(_TIME)
        except ValueError:
            continue  # not a key folder Science Cove made
        folders.append((statement.parent, adopted))
    return folders


def load(root: Path) -> Config | None:
    """The saved settings, or None before ``sci-cove init``."""
    path = config_path(root)
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except OSError as e:
        raise ScienceCoveError(f"couldn't read {path} ({e})") from e
    except ValueError as e:  # not UTF-8, or not TOML
        raise ScienceCoveError(f"{path} is damaged ({e}); fix or delete it") from e
    orcid, key = data.get("orcid"), data.get("key")
    if not isinstance(orcid, str) or not isinstance(key, str):
        raise ScienceCoveError(f"{path} is damaged (needs orcid and key as text); fix or delete it")
    return Config(orcid, Path(key))


def save(root: Path, config: Config) -> None:
    text = tomli_w.dumps({"orcid": config.orcid, "key": str(config.key)})
    make_data_dir(root)
    write_atomic(config_path(root), text.encode())


def make_data_dir(root: Path) -> None:
    """Make the data folder ``root`` if needed, readable only by its owner, as ssh-keygen
    makes ~/.ssh: it lists the SHA-256 of everything you've signed, published or not."""
    root.mkdir(mode=0o700, parents=True, exist_ok=True)


def readable_by_others(root: Path) -> bool:
    """Whether other users may read the data folder ``root``, e.g. one an earlier version
    made. `status` warns, as gpg does about ~/.gnupg, but doesn't change it: that may be
    on purpose. Never on Windows, where each user's folder is private."""
    return os.name == "posix" and root.is_dir() and bool(root.stat().st_mode & 0o077)


def write_atomic(path: Path, data: bytes) -> None:
    """Write ``path`` all at once, so a crash never leaves it half-written."""
    temporary = path.with_name(path.name + ".tmp")
    try:
        with temporary.open("wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())  # on disk before the rename, so a power cut can't empty it
        temporary.replace(path)
    except BaseException:
        with contextlib.suppress(OSError):  # e.g. a full disk: leave nothing behind
            temporary.unlink(missing_ok=True)
        raise
