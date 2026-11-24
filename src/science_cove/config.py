"""Where Science Cove keeps its files, and the user's settings.

~/.sciencecove/
  config.toml               orcid, and the private key to sign with
  keys/<adopted>/           one folder per key, e.g. keys/20261123T195801Z/
    key, key.pub            key or security-key handle (only if made here); public key
    key-statement(.sig)     signed statement linking the key to the ORCID iD
    key-statement.sig.ots   OpenTimestamps proof of that signature (pending until upgraded)
"""

import os
import tomllib
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import tomli_w

from science_cove.errors import ScienceCoveError
from science_cove.keys import Key, read_public_key
from science_cove.timestamps import TimestampError, bitcoin_blocks, hash_matches, stamp, upgrade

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
    """Every key with a signed key statement, newest first. Other folders are ignored."""
    keys: list[Key] = []
    for folder, adopted in _key_folders(root):
        try:
            keys.append(Key(read_public_key(folder / "key.pub"), adopted))
        except (OSError, ValueError) as e:
            raise ScienceCoveError(f"{folder} is damaged ({e}); restore key.pub") from e
    return tuple(keys)


def update_proofs(root: Path) -> dict[Path, list[int] | None]:
    """Stamp each key statement signature that has no proof yet, and upgrade pending
    proofs. For each proof file: the Bitcoin blocks it now claims ([] while pending),
    or None if it couldn't be stamped (calendars unreachable: try again later)."""
    results: dict[Path, list[int] | None] = {}
    for folder, _ in _key_folders(root):
        signature, proof_file = folder / "key-statement.sig", folder / "key-statement.sig.ots"
        if proof_file.exists():
            old = proof_file.read_bytes()
            if not hash_matches(old, signature.read_bytes()):  # raises if damaged
                raise TimestampError(
                    f"{proof_file} is a proof for something else"
                    " (its hash doesn't match key-statement.sig)"
                )
            proof = upgrade(old)
        else:
            old = None
            try:
                proof = stamp(signature.read_bytes())
            except TimestampError:
                results[proof_file] = None
                continue
        if proof != old:
            _write_atomic(proof_file, proof)
        results[proof_file] = bitcoin_blocks(proof)
    return results


def _key_folders(root: Path) -> list[tuple[Path, str]]:
    """(folder, adopted time) for each signed key folder, newest first."""
    folders: list[tuple[Path, str]] = []
    for signature in sorted((root / "keys").glob("*/key-statement.sig"), reverse=True):
        try:
            adopted = datetime.strptime(signature.parent.name, _FOLDER_TIME).strftime(_TIME)
        except ValueError:
            continue  # not a key folder Science Cove made
        folders.append((signature.parent, adopted))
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
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    _write_atomic(config_path(root), text.encode())


def _write_atomic(path: Path, data: bytes) -> None:
    """Write ``path`` all at once, so a crash never leaves it half-written."""
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())  # on disk before the rename, so a power cut can't empty it
    temporary.replace(path)
