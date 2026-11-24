from pathlib import Path

import pytest

from science_cove import config, timestamps
from science_cove.errors import ScienceCoveError
from science_cove.keys import Key

VECTORS = Path(__file__).parent / "vectors"
PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"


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


def test_key_history(tmp_path: Path) -> None:
    def add(adopted: str, signed: bool) -> None:
        folder = config.key_folder(tmp_path, adopted)
        folder.mkdir(parents=True)
        (folder / "key.pub").write_text(PUBLIC_KEY + " comment\n")
        if signed:
            (folder / "key-statement.sig").write_text("sig")

    add("2026-05-06T17:00:00Z", signed=True)
    add("2026-11-23T19:58:01Z", signed=True)
    add("2026-12-01T00:00:00Z", signed=False)  # init failed part-way: not a key
    (tmp_path / "keys" / "backup").mkdir()  # not a folder Science Cove made: ignored
    (tmp_path / "keys" / "backup" / "key-statement.sig").write_text("sig")
    assert config.key_folder(tmp_path, "2026-11-23T19:58:01Z").name == "20261123T195801Z"
    assert config.key_history(tmp_path) == (
        Key(PUBLIC_KEY, "2026-11-23T19:58:01Z"),
        Key(PUBLIC_KEY, "2026-05-06T17:00:00Z"),
    )


def test_key_history_damaged_key_folder(tmp_path: Path) -> None:
    folder = config.key_folder(tmp_path, "2026-11-23T19:58:01Z")
    folder.mkdir(parents=True)
    (folder / "key-statement.sig").write_text("sig")  # signed, but key.pub is missing
    with pytest.raises(ScienceCoveError, match=r"restore key\.pub"):
        config.key_history(tmp_path)


def signed_key_folder(root: Path) -> Path:
    folder = config.key_folder(root, "2026-11-23T19:58:01Z")
    folder.mkdir(parents=True)
    (folder / "key.pub").write_text(PUBLIC_KEY + "\n")
    (folder / "key-statement.sig").write_bytes(b"a signature")
    return folder


def test_update_proofs_stamps_then_upgrades(tmp_path: Path) -> None:  # the real calendars
    proof_file = signed_key_folder(tmp_path) / "key-statement.sig.ots"
    assert config.update_proofs(tmp_path) == {proof_file: []}  # stamped: pending
    proof = proof_file.read_bytes()
    assert timestamps.hash_matches(proof, b"a signature")
    assert config.update_proofs(tmp_path) == {proof_file: []}  # upgraded: still pending
    assert timestamps.hash_matches(proof_file.read_bytes(), b"a signature")
    assert sorted(p.name for p in proof_file.parent.iterdir()) == [
        "key-statement.sig",
        "key-statement.sig.ots",
        "key.pub",
    ]  # no temporary file left


def test_update_proofs_offline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(timestamps, "CALENDARS", ["https://127.0.0.1:9", "https://127.0.0.1:8"])
    proof_file = signed_key_folder(tmp_path) / "key-statement.sig.ots"
    assert config.update_proofs(tmp_path) == {proof_file: None}  # try again later
    assert not proof_file.exists()


def test_update_proofs_confirmed_and_damaged(tmp_path: Path) -> None:
    folder = signed_key_folder(tmp_path)
    proof_file = folder / "key-statement.sig.ots"
    proof_file.write_bytes((VECTORS / "confirmed.ots").read_bytes())  # already in Bitcoin
    with pytest.raises(timestamps.TimestampError, match="a proof for something else"):
        config.update_proofs(tmp_path)  # it doesn't prove this signature
    (folder / "key-statement.sig").write_bytes((VECTORS / "confirmed.bin").read_bytes())
    assert config.update_proofs(tmp_path) == {proof_file: [953434, 953467, 953472]}
    proof_file.write_bytes(b"damaged")
    with pytest.raises(timestamps.TimestampError, match="not an OpenTimestamps proof"):
        config.update_proofs(tmp_path)
