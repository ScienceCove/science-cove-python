import errno
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

import scicove.cli
from scicove import __version__, config, sshsig, timestamps
from scicove.cli import app
from scicove.cove import Cove, make_cove, parse_cove, timestamped_data
from scicove.errors import ScienceCoveError
from scicove.keys import fingerprint, generate_key, key_statement
from scicove.orcid import (
    UNREADABLE,
    InvalidOrcidError,
    OrcidLockedError,
    Profile,
    gen_bio_key_text,
)
from scicove.signing import KEY_NAMESPACE, verify


def test_version() -> None:
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output == f"sci-cove {__version__}\n"


def test_python_dash_m() -> None:
    out = subprocess.run(
        [sys.executable, "-m", "scicove", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout.strip() == f"sci-cove {__version__}"


def test_installed_command() -> None:
    """The ``sci-cove`` command from ``[project.scripts]`` is installed and runs."""
    command = shutil.which("sci-cove", path=Path(sys.executable).parent)
    assert command is not None
    out = subprocess.run([command, "--version"], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == f"sci-cove {__version__}"


@pytest.mark.parametrize(
    "args",
    [
        ["sign", "no-such-file.pdf"],
        ["sign", "--wiat", "paper.pdf"],  # a mistyped option
        ["sign", "."],  # a folder
        ["status", "--bogus"],
        ["verify", "no-such-file.pdf"],
    ],
)
def test_wrong_usage_exits_2(args: list[str]) -> None:
    """2 never means "it worked, come back later": that's 3, so scripts can tell them apart."""
    assert CliRunner().invoke(app, args).exit_code == 2


def test_library_does_not_import_cli() -> None:
    """No library module (everything outside ``cli``) may pull in Typer."""
    code = """
import importlib, pkgutil, sys, scicove
for module in pkgutil.iter_modules(scicove.__path__):
    if module.name not in ("cli", "__main__"):
        importlib.import_module("scicove." + module.name)
print("typer" in sys.modules)
"""
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "False"


VECTORS = Path(__file__).parent / "vectors"
REAL_CALENDARS = timestamps.CALENDARS  # before the home fixture switches them off
INIT = ["init", "--orcid", "0000-0002-1825-0097", "--no-passphrase"]


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A fake home folder, so the user's real ~/.ssh and ~/.sciencecove are never touched."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))  # Windows
    monkeypatch.setenv("COVE_DATA_DIR", str(tmp_path / ".sciencecove"))
    monkeypatch.setattr(timestamps, "CALENDARS", [])  # fast: no timestamps unless a test asks
    return tmp_path


def test_init_new_key_and_orcid(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(timestamps, "CALENDARS", REAL_CALENDARS)
    runner = CliRunner()
    result = runner.invoke(app, INIT, input="1\ny\n")  # 1 = create a new key; approve
    assert result.exit_code == 0, result.output
    root = home / ".sciencecove"
    (key,) = config.key_history(root)
    folder = config.key_folder(root, key.adopted)
    assert config.load(root) == config.Config("0000-0002-1825-0097", (folder / "key").resolve())
    assert fingerprint(key.public_key) == fingerprint((folder / "key.pub").read_text())
    assert "Josiah Carberry" in result.output
    assert "Brown University" in result.output
    assert gen_bio_key_text([key]) in result.output
    assert "Timestamp    pending" in result.output

    cove = parse_cove((folder / config.KEY_STATEMENT).read_bytes())
    assert cove.statement == key_statement(
        "0000-0002-1825-0097", fingerprint(key.public_key), key.adopted
    )
    assert verify(cove.statement, cove.signature, KEY_NAMESPACE, key.public_key)
    assert cove.proof is not None
    assert timestamps.hash_matches(cove.proof, timestamped_data(cove))
    assert timestamps.bitcoin_blocks(cove.proof) == []

    result = runner.invoke(app, ["orcid"])
    assert result.exit_code == 0
    assert gen_bio_key_text([key]) in result.output

    result = runner.invoke(app, INIT, input="1\ny\n")
    assert isinstance(result.exception, ScienceCoveError)  # already set up


def test_init_choose_existing_ssh_key(home: Path) -> None:
    existing = home / ".ssh" / "id_ed25519"
    generate_key(existing, empty_passphrase=True)
    result = CliRunner().invoke(app, INIT, input="4\ny\n")  # 4 = first existing key
    assert result.exit_code == 0, result.output
    assert str(existing) in result.output  # listed in the menu
    root = home / ".sciencecove"
    settings = config.load(root)
    assert settings is not None
    assert settings.key == existing.resolve()
    (key,) = config.key_history(root)
    folder = config.key_folder(root, key.adopted)
    assert sorted(p.name for p in folder.iterdir()) == [  # no private key copied in
        config.KEY_STATEMENT,
        "key.pub",
    ]


def test_init_enter_a_path(home: Path) -> None:
    key = home / "elsewhere" / "k"
    generate_key(key, empty_passphrase=True)
    result = CliRunner().invoke(app, INIT, input="4\n~/elsewhere/k\ny\n")  # 4 = a path
    assert result.exit_code == 0, result.output
    settings = config.load(home / ".sciencecove")
    assert settings is not None
    assert settings.key == key.resolve()


def test_init_stops_if_not_approved(home: Path) -> None:
    result = CliRunner().invoke(app, INIT, input="1\nn\n")  # a new key, then "no"
    assert result.exit_code == 1
    assert "Josiah Carberry" in result.output  # the summary was shown
    assert "new key, saved in" in result.output
    assert not (home / ".sciencecove").exists()  # nothing created, not even the key


@pytest.mark.parametrize(("answer", "exit_code"), [("y", 0), ("n", 1), ("", 1)])
def test_init_offline_asks_to_continue(
    home: Path, monkeypatch: pytest.MonkeyPatch, answer: str, exit_code: int
) -> None:
    for name in ("HTTPS_PROXY", "https_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")  # offline: nothing listens there
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    result = CliRunner().invoke(app, INIT, input=f"1\n{answer}\n")  # default: no
    assert result.exit_code == exit_code, result.output
    assert "can't be checked" in result.output
    assert "couldn't check: ORCID unreachable" in result.output
    assert (config.load(home / ".sciencecove") is not None) == (answer == "y")


def test_init_without_timestamp_calendars(home: Path) -> None:
    result = CliRunner().invoke(app, [*INIT, "--new-key", "--yes"])  # calendars switched off
    assert result.exit_code == 0, result.output
    assert "Timestamp    not yet" in result.output
    assert "couldn't reach the timestamp calendars" in result.output
    root = home / ".sciencecove"
    (key,) = config.key_history(root)
    statement_file = config.key_folder(root, key.adopted) / config.KEY_STATEMENT
    assert parse_cove(statement_file.read_bytes()).proof is None


@pytest.mark.skipif(os.name != "posix", reason="Windows keeps each user's folders private")
@pytest.mark.parametrize("key", ["--new-key", "--key"])
def test_init_makes_the_data_folder_private(home: Path, key: str) -> None:
    """Like ~/.ssh: other users can't see the hashes of what you sign, or your ORCID iD."""
    args = [key] if key == "--new-key" else ["--key", str(home / "elsewhere" / "k")]
    if key == "--key":
        generate_key(home / "elsewhere" / "k", empty_passphrase=True)
    assert CliRunner().invoke(app, [*INIT, *args, "-y"]).exit_code == 0
    assert stat.S_IMODE((home / ".sciencecove").stat().st_mode) == 0o700


def test_init_all_options_no_questions(home: Path) -> None:
    existing = home / "elsewhere" / "k"
    generate_key(existing, empty_passphrase=True)
    result = CliRunner().invoke(app, [*INIT, "--key", str(existing), "-y"], input="")
    assert result.exit_code == 0, result.output
    assert "Use this ORCID record and key?" not in result.output  # nothing asked
    settings = config.load(home / ".sciencecove")
    assert settings is not None
    assert settings.key == existing.resolve()


@pytest.mark.usefixtures("post_quantum")
@pytest.mark.parametrize(
    ("args", "typed"),
    [
        (INIT, "3\ny\n"),  # 3 = a new post-quantum key; approve
        ([*INIT, "--new-post-quantum-key", "-y"], ""),
    ],
)
def test_init_new_post_quantum_key(home: Path, args: list[str], typed: str) -> None:
    result = CliRunner().invoke(app, args, input=typed)
    assert result.exit_code == 0, result.output
    assert "new post-quantum key, saved in" in result.output
    root = home / ".sciencecove"
    (key,) = config.key_history(root)
    assert key.public_key.startswith("ssh-mldsa44-ed25519 ")
    folder = config.key_folder(root, key.adopted)
    cove = parse_cove((folder / config.KEY_STATEMENT).read_bytes())
    assert verify(cove.statement, cove.signature, KEY_NAMESPACE, key.public_key)


@pytest.mark.parametrize("command", ["init", "replace-key"])
def test_help_names_each_flag_once(command: str) -> None:
    """A flag declared without its name gets an extra --no-... form from Typer."""
    result = CliRunner().invoke(app, [command, "--help"], env={"COLUMNS": "100"})
    assert result.exit_code == 0
    shown = re.sub(r"\x1b\[[0-9;]*m", "", result.output)  # colored where a CI forces it
    assert "--no-passphrase" in shown
    assert "--no-no-" not in shown


def test_init_one_key_option_only(home: Path) -> None:
    result = CliRunner().invoke(app, [*INIT, "--new-key", "--new-security-key"])
    assert isinstance(result.exception, ScienceCoveError)
    assert "choose only one" in str(result.exception)
    assert not (home / ".sciencecove").exists()


def test_init_confirms_a_typed_orcid_before_the_key(home: Path) -> None:
    typed = "0000-0002-1825-0097\ny\n1\ny\n"  # iD, "this is me", new key, approve
    result = CliRunner().invoke(app, ["init", "--no-passphrase"], input=typed)
    assert result.exit_code == 0, result.output
    out = result.output
    assert out.index("Josiah Carberry") < out.index("Is this you?") < out.index("Which key")


def test_init_asks_again_for_a_bad_or_rejected_orcid(home: Path) -> None:
    typed = (
        "0000-0002-1825-0098\n"  # wrong check digit
        "0000-0001-6151-2200\n"  # merged into another record
        "0000-0002-1825-0097\nn\n"  # "not me"
        "0000-0002-1825-0097\ny\n1\ny\n"  # accepted
    )
    result = CliRunner().invoke(app, ["init", "--no-passphrase"], input=typed)
    assert result.exit_code == 0, result.output
    assert "wrong check digit" in result.output
    assert "merged into 0000-0003-3188-6273" in result.output
    assert result.output.count("Is this you?") == 2
    settings = config.load(home / ".sciencecove")
    assert settings is not None
    assert settings.orcid == "0000-0002-1825-0097"


def test_init_refuses_signatures_verifiers_would_reject(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """e.g. a security key made with -O no-touch-required: ssh-keygen accepts its
    signatures, but verifiers require the touch flag. Needs a device, so simulated."""

    def rejects(data: bytes, signature: bytes, namespace: str, public_key: str) -> bool:
        return False

    monkeypatch.setattr(sshsig, "verify", rejects)
    result = CliRunner().invoke(app, [*INIT, "--new-key", "-y"])
    assert isinstance(result.exception, ScienceCoveError)
    assert "makes signatures Science Cove can't accept" in str(result.exception)
    assert config.load(home / ".sciencecove") is None  # nothing saved
    assert list((home / ".sciencecove" / "keys").glob("*")) == []  # the new key removed


def test_init_rejects_key_that_cannot_sign(home: Path) -> None:
    key = home / "k"
    generate_key(key, empty_passphrase=True)
    key.unlink()  # only the .pub is left
    result = CliRunner().invoke(app, [*INIT, "--key", f"{key}.pub"], input="y\n")
    assert isinstance(result.exception, ScienceCoveError)
    assert config.load(home / ".sciencecove") is None  # nothing saved


def test_init_rejects_a_locked_orcid_record(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Unlike an unreachable ORCID, a locked record can't have a key added to its bio."""

    def locked(orcid: str) -> Profile:
        raise OrcidLockedError(f"ORCID record {orcid} is locked by ORCID for now")

    monkeypatch.setattr(scicove.cli, "fetch_profile", locked)
    result = CliRunner().invoke(app, [*INIT, "--new-key", "-y"])
    assert isinstance(result.exception, InvalidOrcidError)
    assert "is locked by ORCID for now, so its bio can't list a key yet" in str(result.exception)
    assert not (home / ".sciencecove").exists()


def test_init_rejects_bad_orcid(home: Path) -> None:
    result = CliRunner().invoke(app, ["init", "--orcid", "0000-0002-1825-0098"])
    assert isinstance(result.exception, ScienceCoveError)
    assert not (home / ".sciencecove").exists()  # checked before choosing a key


@pytest.mark.skipif(sys.platform == "win32", reason="uses a shell script")
def test_init_cleans_up_a_new_key_if_setup_fails(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = home / "failing-ssh-keygen"
    script.write_text("#!/bin/sh\nexit 1\n")  # every ssh-keygen call fails
    script.chmod(0o755)
    monkeypatch.setenv("COVE_SSH_KEYGEN", str(script))
    result = CliRunner().invoke(app, [*INIT, "--new-key", "-y"])
    assert isinstance(result.exception, ScienceCoveError)
    assert list((home / ".sciencecove" / "keys").glob("*")) == []  # no stray key left


def test_init_refuses_wrong_key_type_before_asking(home: Path) -> None:
    rsa = home / "rsa"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "rsa", "-b", "1024", "-N", "", "-f", str(rsa)], check=True
    )
    result = CliRunner().invoke(app, [*INIT, "--key", str(rsa)])
    assert isinstance(result.exception, ScienceCoveError)
    assert "RSA" in str(result.exception)
    assert "Use this ORCID record and key?" not in result.output


def test_init_rejects_a_menu_number_that_does_not_exist(home: Path) -> None:
    result = CliRunner().invoke(app, INIT, input="9\n")
    assert isinstance(result.exception, ScienceCoveError)
    assert "no choice 9" in str(result.exception)


def test_errors_are_printed_plainly(tmp_path: Path) -> None:
    """The real command shows ``Error: ...`` and exits 1, with no traceback."""
    env = {**os.environ, "COVE_DATA_DIR": str(tmp_path)}
    out = subprocess.run(
        [sys.executable, "-m", "scicove", "orcid"], capture_output=True, text=True, env=env
    )
    assert out.returncode == 1
    assert out.stderr == "Error: Not set up yet; run `sci-cove init`\n"


RUN_THE_COMMAND = """
import ssl, sys
from scicove import cli
sys.argv = ["sci-cove", "--version"]
try:
    cli.main()
except SystemExit:
    pass
"""


def test_the_command_trusts_the_system_certificates() -> None:
    code = RUN_THE_COMMAND + "import truststore\nprint(ssl.SSLContext is truststore.SSLContext)\n"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.splitlines()[-1] == "True"


@pytest.mark.skipif(sys.platform != "darwin", reason="python.org's macOS Python")
def test_calendars_work_without_python_certificates() -> None:  # the real calendars
    """Python from python.org on macOS has no certificates until "Install Certificates":
    the calendars were never reached, though ORCID (with certifi) was. Simulated by giving
    OpenSSL no certificates; the command then uses the Keychain's."""
    no_certificates = "import ssl\nssl.SSLContext.set_default_verify_paths = lambda self: None\n"
    stamp = "from scicove import timestamps\ntimestamps.stamp(b'hello')\nprint('stamped')\n"
    code = no_certificates + RUN_THE_COMMAND + stamp
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert out.stdout.splitlines()[-1:] == ["stamped"], out.stderr


def test_output_a_redirect_cant_encode_is_escaped(tmp_path: Path) -> None:
    """As on Windows with output redirected: the system's code page, not UTF-8."""
    env = {**os.environ, "COVE_DATA_DIR": str(tmp_path), "PYTHONIOENCODING": "cp1252"}
    out = subprocess.run(
        [sys.executable, "-m", "scicove", "list", "M\u00fcller\u2013\u6570\u636e"],
        capture_output=True,
        encoding="cp1252",  # and reads Windows' \r\n line endings as \n
        env=env,
    )
    assert out.returncode == 0, out.stderr
    # What cp1252 has is written as it is; the rest is escaped, not a crash.
    assert out.stdout == "No signed works matching 'M\u00fcller\u2013\\u6570\\u636e'.\n"


def test_file_errors_are_one_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """e.g. a full disk: what and where, not a traceback. The name is escaped, as it can
    come from outside."""

    def disk_full() -> None:
        raise OSError(errno.ENOSPC, "No space left on device", "paper\x1b[2J.pdf")

    monkeypatch.setattr(scicove.cli, "app", disk_full)
    with pytest.raises(SystemExit) as exit:
        scicove.cli.main()
    assert exit.value.code == 1
    assert capsys.readouterr().err == "Error: paper\\x1b[2J.pdf: No space left on device\n"


def test_init_never_removes_a_folder_it_did_not_create(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    existing = home / ".sciencecove" / "keys" / "20261123T195801Z"
    existing.mkdir(parents=True)
    (existing / "key").write_text("an older key")

    def same_second(root: Path, adopted: str) -> Path:  # a clash with an existing folder
        return existing

    monkeypatch.setattr(config, "key_folder", same_second)
    result = CliRunner().invoke(app, [*INIT, "--new-key", "-y"])
    assert isinstance(result.exception, ScienceCoveError)  # "already exists"
    assert (existing / "key").read_text() == "an older key"


def test_init_refuses_when_old_keys_remain(home: Path) -> None:
    assert CliRunner().invoke(app, [*INIT, "--new-key", "-y"]).exit_code == 0
    config.config_path(home / ".sciencecove").unlink()  # "start over", keeping keys/
    result = CliRunner().invoke(app, [*INIT, "--new-key", "-y"])
    assert isinstance(result.exception, ScienceCoveError)
    assert "move that folder to start over" in str(result.exception)
    assert len(config.key_history(home / ".sciencecove")) == 1  # nothing added


@pytest.fixture
def set_up(home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """``init`` done (calendars off), and a stand-in bio listing the new key as active."""
    assert CliRunner().invoke(app, [*INIT, "--new-key", "-y"]).exit_code == 0
    (key,) = config.key_history(home / ".sciencecove")
    bio: dict[str, str | None] = {fingerprint(key.public_key): None}

    def listed(orcid: str) -> dict[str, str | None]:  # stands in for the real ORCID bio
        return bio

    monkeypatch.setattr(scicove.cli, "fetch_listed_keys", listed)
    return home / ".sciencecove"


@pytest.mark.skipif(os.name != "posix", reason="Windows keeps each user's folders private")
def test_status_warns_if_others_can_read_the_data_folder(set_up: Path) -> None:
    """e.g. made by an earlier version. Like gpg, it warns but changes nothing: a shared
    folder may be on purpose."""
    assert "Warning: other users" not in CliRunner().invoke(app, ["status"]).stderr
    set_up.chmod(0o755)
    result = CliRunner().invoke(app, ["status"])
    assert f"Warning: other users can read {set_up}; to stop them, run `chmod 700 {set_up}`" in (
        result.stderr
    )
    assert stat.S_IMODE(set_up.stat().st_mode) == 0o755


def test_status_pending_timestamp(set_up: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(timestamps, "CALENDARS", REAL_CALENDARS)
    result = CliRunner().invoke(app, ["status"])
    assert result.exit_code == 3, result.output  # waiting
    assert "lists your keys correctly" in result.output
    assert "Timestamp    pending" in result.output  # stamped now: init had no calendars
    (key,) = config.key_history(set_up)
    statement_file = config.key_folder(set_up, key.adopted) / config.KEY_STATEMENT
    assert parse_cove(statement_file.read_bytes()).proof is not None


@pytest.fixture
def confirmed(home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Set up with the test-only key in tests/vectors, whose key statement is confirmed in
    Bitcoin, and a stand-in bio listing it. The public key stands in for the private one."""
    root = home / ".sciencecove"
    shutil.copytree(VECTORS / "keys", root / "keys")
    (key,) = config.key_history(root)
    public_key_file = config.key_folder(root, key.adopted) / "key.pub"
    config.save(root, config.Config("0000-0002-1825-0097", public_key_file))
    bio: dict[str, str | None] = {fingerprint(key.public_key): None}

    def listed(orcid: str) -> dict[str, str | None]:  # stands in for the real ORCID bio
        return bio

    monkeypatch.setattr(scicove.cli, "fetch_listed_keys", listed)
    return root


def test_status_all_good(confirmed: Path) -> None:  # the real explorers
    result = CliRunner().invoke(app, ["status"])
    assert result.exit_code == 0, result.output
    assert "finalized at 2026-12-09 19:19 UTC (± 2 hours)" in result.output  # block 979460
    assert "Josiah Carberry" in result.output


OTHER_KEY = fingerprint(
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"
)


@pytest.mark.parametrize(
    ("bio", "expected_rows"),
    [
        ("empty", ["| * | {mine} | active | missing |"]),
        ("replaced", ["| * | {mine} | active | replaced 2026-12-01T00:00:00Z |"]),
        ("extra", ["| | {mine} | active | active |", "| * | {other} | missing | active |"]),
        ("unreadable", ["| * | {mine} | active | unreadable |"]),
    ],
)
def test_status_bio_problems(
    set_up: Path, monkeypatch: pytest.MonkeyPatch, bio: str, expected_rows: list[str]
) -> None:
    (key,) = config.key_history(set_up)
    mine = fingerprint(key.public_key)
    bios: dict[str, dict[str, str | None]] = {
        "empty": {},
        "replaced": {mine: "2026-12-01T00:00:00Z"},
        "extra": {mine: None, OTHER_KEY: None},
        "unreadable": {mine: UNREADABLE},
    }

    def listed(orcid: str) -> dict[str, str | None]:  # stands in for the real ORCID bio
        return bios[bio]

    monkeypatch.setattr(scicove.cli, "fetch_listed_keys", listed)
    result = CliRunner().invoke(app, ["status"])
    assert result.exit_code == 1, result.output
    assert "doesn't match your keys" in result.output
    lines = [" ".join(line.split()) for line in result.output.splitlines()]  # ignore spacing
    table = [line for line in lines if line.startswith("| ") and "SHA256:" in line]
    assert table == [row.format(mine=mine, other=OTHER_KEY) for row in expected_rows]
    assert ('mistyped "replaced" line' in result.output) == (bio == "unreadable")
    # The text to paste, as `sci-cove orcid` prints it (indented, which the bio ignores).
    text = gen_bio_key_text(config.key_history(set_up))
    assert "\n".join(f"  {line}" for line in text.splitlines()) in result.output


def test_status_key_file_moved(set_up: Path) -> None:
    settings = config.load(set_up)
    assert settings is not None
    settings.key.rename(settings.key.with_name("moved"))
    result = CliRunner().invoke(app, ["status"])
    assert result.exit_code == 1, result.output
    assert "Key          PROBLEM: couldn't read the key" in result.output


def test_status_orcid_offline(set_up: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HTTPS_PROXY", "https_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")  # offline: nothing listens there
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    result = CliRunner().invoke(app, ["status"])
    assert result.exit_code == 3, result.output
    assert "ORCID bio    couldn't check" in result.output


def test_status_before_init(home: Path) -> None:
    result = CliRunner().invoke(app, ["status"])
    assert isinstance(result.exception, ScienceCoveError)
    assert "Not set up yet" in str(result.exception)


def test_status_orcid_record_locked(set_up: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verifiers wait for a lock to lift; its owner should sort it out with ORCID."""

    def locked(orcid: str) -> Profile:
        raise OrcidLockedError(f"ORCID record {orcid} is locked by ORCID for now")

    monkeypatch.setattr(scicove.cli, "fetch_profile", locked)
    result = CliRunner().invoke(app, ["status"])
    assert result.exit_code == 1, result.output
    assert "ORCID bio    PROBLEM: ORCID record 0000-0002-1825-0097 is locked" in result.output


def test_status_orcid_record_unusable(set_up: Path) -> None:  # the real ORCID API
    settings = config.load(set_up)
    assert settings is not None
    config.save(set_up, config.Config("0000-0001-6151-2200", settings.key))  # a merged record
    result = CliRunner().invoke(app, ["status"])
    assert result.exit_code == 1, result.output
    assert "ORCID bio    PROBLEM: ORCID iD 0000-0001-6151-2200 was merged" in result.output


def test_status_damaged_proof(set_up: Path) -> None:
    (key,) = config.key_history(set_up)
    path = config.key_folder(set_up, key.adopted) / config.KEY_STATEMENT
    cove = parse_cove(path.read_bytes())
    path.write_bytes(make_cove(Cove(cove.statement, cove.signature, b"junk")))
    result = CliRunner().invoke(app, ["status"])
    assert result.exit_code == 1, result.output
    assert "Timestamp    PROBLEM: not an OpenTimestamps proof" in result.output


def test_status_damaged_key_statement(set_up: Path) -> None:
    (key,) = config.key_history(set_up)
    (config.key_folder(set_up, key.adopted) / config.KEY_STATEMENT).write_bytes(b"junk")
    result = CliRunner().invoke(app, ["status"])
    assert result.exit_code == 1, result.output
    assert "Timestamp    PROBLEM: not a Science Cove .cove file" in result.output


def test_status_explorers_unreachable(confirmed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(timestamps, "EXPLORERS", ["https://127.0.0.1:9", "https://127.0.0.1:8"])
    result = CliRunner().invoke(app, ["status"])
    assert result.exit_code == 3, result.output  # waiting, not a problem
    assert "finalized, but couldn't be checked (explorers unreachable)" in result.output
