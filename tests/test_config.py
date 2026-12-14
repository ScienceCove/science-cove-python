import shutil
from pathlib import Path

import pytest

from scicove import config, timestamps
from scicove.cove import Cove, InvalidCoveError, make_cove, parse_cove, timestamped_data
from scicove.errors import ScienceCoveError
from scicove.keys import Key

VECTORS = Path(__file__).parent / "vectors"
# A test-only key's folder. Its key statement's proof is confirmed in Bitcoin block 979460,
# with the unconfirmed calendars' branches removed so tests never need to upgrade it.
(VECTOR_FOLDER,) = (path.parent for path in (VECTORS / "keys").glob("*/key-statement.cove"))
CONFIRMED = parse_cove((VECTOR_FOLDER / config.KEY_STATEMENT).read_bytes())
UNSTAMPED = Cove(CONFIRMED.statement, CONFIRMED.signature)
PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"
OLDER_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC"


def test_round_trip(tmp_path: Path) -> None:
    saved = config.Config("0000-0002-1825-0097", tmp_path / 'odd "name" \\ 🔑 \x7f key')
    config.save(tmp_path, saved)
    assert config.load(tmp_path) == saved
    assert [p.name for p in tmp_path.iterdir()] == ["config.toml"]  # no temporary file left


def test_missing_is_none(tmp_path: Path) -> None:
    assert config.load(tmp_path) is None


@pytest.mark.parametrize(
    "content",
    [
        b"key = 'x'\n",  # no orcid
        b"orcid = 5\nkey = 'x'\n",  # not text
        b'orcid = "0000-0002-1825-0097"\nkey = \'x\n',  # not TOML
        b"\xff\xfe",  # not UTF-8
    ],
)
def test_damaged_is_rejected(tmp_path: Path, content: bytes) -> None:
    config.config_path(tmp_path).write_bytes(content)
    with pytest.raises(ScienceCoveError, match="damaged"):
        config.load(tmp_path)


def test_unreadable_is_rejected(tmp_path: Path) -> None:
    config.config_path(tmp_path).mkdir()  # a folder where the file should be
    with pytest.raises(ScienceCoveError, match="couldn't read"):
        config.load(tmp_path)


def test_data_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))  # Windows
    monkeypatch.setenv("COVE_DATA_DIR", "~/cove")
    assert config.data_dir() == tmp_path / "cove"
    monkeypatch.delenv("COVE_DATA_DIR")
    assert config.data_dir() == tmp_path / ".sciencecove"


def add_key(root: Path, adopted: str, public_key: str, signed: bool = True) -> Path:
    folder = config.key_folder(root, adopted)
    folder.mkdir(parents=True)
    (folder / "key.pub").write_text(public_key + " comment\n")
    if signed:
        (folder / config.KEY_STATEMENT).write_text("statement")
    return folder


def test_key_history(tmp_path: Path) -> None:
    """A key was replaced when the next one was adopted."""
    add_key(tmp_path, "2026-05-06T17:00:00Z", OLDER_KEY)
    add_key(tmp_path, "2026-11-23T19:58:01Z", PUBLIC_KEY)
    add_key(tmp_path, "2026-12-01T00:00:00Z", OLDER_KEY, signed=False)  # init failed: not a key
    (tmp_path / "keys" / "backup").mkdir()  # not a folder Science Cove made: ignored
    (tmp_path / "keys" / "backup" / config.KEY_STATEMENT).write_text("statement")
    assert config.key_folder(tmp_path, "2026-11-23T19:58:01Z").name == "20261123T195801Z"
    assert config.key_history(tmp_path) == (
        Key(PUBLIC_KEY, "2026-11-23T19:58:01Z"),
        Key(OLDER_KEY, "2026-05-06T17:00:00Z", "2026-11-23T19:58:01Z"),
    )


def test_a_key_can_be_replaced_earlier(tmp_path: Path) -> None:
    """e.g. it was stolen before it was replaced: the earlier time is kept."""
    old = add_key(tmp_path, "2026-05-06T17:00:00Z", OLDER_KEY)
    config.set_replaced(old, "2026-11-20T09:00:00Z")
    add_key(tmp_path, "2026-11-23T19:58:01Z", PUBLIC_KEY)
    assert config.key_history(tmp_path)[1].replaced == "2026-11-20T09:00:00Z"
    config.set_replaced(old, None)
    assert config.key_history(tmp_path)[1].replaced == "2026-11-23T19:58:01Z"


def test_the_newest_key_is_never_replaced(tmp_path: Path) -> None:
    """A replacement that stopped before the new key's statement was written leaves the
    current key current."""
    config.set_replaced(
        add_key(tmp_path, "2026-05-06T17:00:00Z", PUBLIC_KEY), "2026-11-20T09:00:00Z"
    )
    assert config.key_history(tmp_path) == (Key(PUBLIC_KEY, "2026-05-06T17:00:00Z"),)


def test_a_replaced_time_never_comes_after_the_next_key(tmp_path: Path) -> None:
    old = add_key(tmp_path, "2026-05-06T17:00:00Z", OLDER_KEY)
    (old / config.REPLACED).write_text("2026-12-25T00:00:00Z\n")  # e.g. edited by hand
    add_key(tmp_path, "2026-11-23T19:58:01Z", PUBLIC_KEY)
    assert config.key_history(tmp_path)[1].replaced == "2026-11-23T19:58:01Z"


@pytest.mark.parametrize("text", ["soon\n", "2026-11-20\n", "", "2026-11-20T09:00:00Z\u00e9"])
def test_a_damaged_replaced_time(tmp_path: Path, text: str) -> None:
    old = add_key(tmp_path, "2026-05-06T17:00:00Z", OLDER_KEY)
    (old / config.REPLACED).write_text(text, encoding="utf-8")
    add_key(tmp_path, "2026-11-23T19:58:01Z", PUBLIC_KEY)
    with pytest.raises(ScienceCoveError, match="replaced is damaged"):
        config.key_history(tmp_path)
    with pytest.raises(ValueError, match=r"does not match format|unconverted data"):
        config.set_replaced(old, text.strip())


def test_key_history_damaged_key_folder(tmp_path: Path) -> None:
    folder = config.key_folder(tmp_path, "2026-11-23T19:58:01Z")
    folder.mkdir(parents=True)
    (folder / config.KEY_STATEMENT).write_text("statement")  # signed, but key.pub is missing
    with pytest.raises(ScienceCoveError, match=r"restore key\.pub"):
        config.key_history(tmp_path)


def key_statement_file(root: Path, cove: Cove) -> Path:
    """The vector's key folder in ``root``, with ``cove`` as its key statement."""
    folder = root / "keys" / VECTOR_FOLDER.name
    folder.mkdir(parents=True, exist_ok=True)
    shutil.copy(VECTOR_FOLDER / "key.pub", folder)
    path = folder / config.KEY_STATEMENT
    path.write_bytes(make_cove(cove))
    return path


def test_update_proofs_stamps_then_upgrades(tmp_path: Path) -> None:  # the real calendars
    path = key_statement_file(tmp_path, UNSTAMPED)
    assert config.update_proofs(tmp_path) == {path: []}  # stamped: pending
    cove = parse_cove(path.read_bytes())
    assert (cove.statement, cove.signature) == (UNSTAMPED.statement, UNSTAMPED.signature)
    assert cove.proof is not None
    assert timestamps.hash_matches(cove.proof, timestamped_data(cove))
    assert config.update_proofs(tmp_path) == {path: []}  # upgraded: still pending
    assert parse_cove(path.read_bytes()).statement == UNSTAMPED.statement
    assert sorted(p.name for p in path.parent.iterdir()) == [
        config.KEY_STATEMENT,
        "key.pub",
    ]  # no temporary file left


def test_update_proofs_offline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(timestamps, "CALENDARS", ["https://127.0.0.1:9", "https://127.0.0.1:8"])
    path = key_statement_file(tmp_path, UNSTAMPED)
    assert config.update_proofs(tmp_path) == {path: None}  # try again later
    assert path.read_bytes() == make_cove(UNSTAMPED)  # unchanged


def test_update_proofs_confirmed_and_damaged(tmp_path: Path) -> None:
    path = key_statement_file(tmp_path, CONFIRMED)
    assert CONFIRMED.proof is not None
    blocks = timestamps.bitcoin_blocks(CONFIRMED.proof)
    assert blocks  # already in Bitcoin
    assert config.update_proofs(tmp_path) == {path: blocks}
    assert path.read_bytes() == make_cove(CONFIRMED)  # nothing to upgrade

    other = (VECTORS / "confirmed.ots").read_bytes()  # a real proof of something else
    path.write_bytes(make_cove(Cove(UNSTAMPED.statement, UNSTAMPED.signature, other)))
    with pytest.raises(timestamps.TimestampError, match="a proof for something else"):
        config.update_proofs(tmp_path)
    path.write_bytes(make_cove(Cove(UNSTAMPED.statement, UNSTAMPED.signature, b"damaged")))
    with pytest.raises(timestamps.TimestampError, match="not an OpenTimestamps proof"):
        config.update_proofs(tmp_path)
    path.write_bytes(b"damaged")
    with pytest.raises(InvalidCoveError):
        config.update_proofs(tmp_path)


def test_write_atomic_leaves_nothing_behind_when_it_fails(tmp_path: Path) -> None:
    target = tmp_path / "paper.pdf.0000-0002-1825-0097.cove"
    target.mkdir()  # a folder in the way: the rename fails
    (target / "inside").write_text("x")
    with pytest.raises((IsADirectoryError, PermissionError)):  # PermissionError on Windows
        config.write_atomic(target, b"data")
    assert sorted(p.name for p in tmp_path.iterdir()) == [target.name]  # no .tmp file
