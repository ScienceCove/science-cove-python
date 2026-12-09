"""The ``sci-cove`` command line. The only module allowed to print or exit."""

import shutil
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from science_cove import __version__, config, sshsig
from science_cove.cove import Cove, InvalidCoveError, make_cove, parse_cove
from science_cove.errors import ScienceCoveError
from science_cove.keys import (
    InvalidKeyError,
    Key,
    NewKeyType,
    find_keys,
    fingerprint,
    generate_key,
    key_fingerprint,
    key_statement,
)
from science_cove.orcid import (
    InvalidOrcidError,
    OrcidUnreachableError,
    Profile,
    fetch_listed_keys,
    fetch_profile,
    gen_bio_key_text,
    parse_orcid,
)
from science_cove.signing import KEY_NAMESPACE, sign, signature_public_key, verify
from science_cove.timestamps import TimestampError, confirmed_time

app = typer.Typer(
    name="sci-cove",
    help="Verifiable authorship and timestamping for research artifacts.",
    no_args_is_help=True,
    add_completion=False,
)


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"sci-cove {__version__}")
        raise typer.Exit


@app.callback()
def root(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_print_version, is_eager=True, help="Show the version and exit."
        ),
    ] = False,
) -> None:
    """Verifiable authorship and timestamping for research artifacts."""


@dataclass(frozen=True)
class _NewKey:
    """A key to create once the user approves."""

    key_type: NewKeyType


@app.command()
def init(
    orcid: Annotated[
        str | None, typer.Option(help="e.g. 0000-0002-1825-0097; asked for if not given.")
    ] = None,
    key: Annotated[
        Path | None,
        typer.Option(
            exists=True,
            dir_okay=False,
            help="Use this private key or security-key handle instead of choosing.",
        ),
    ] = None,
    new_key: Annotated[
        bool, typer.Option("--new-key", help="Create a new key instead of choosing.")
    ] = False,
    new_security_key: Annotated[
        bool,
        typer.Option(
            "--new-security-key",
            help="Create a new key on a security key (e.g. YubiKey) instead of choosing.",
        ),
    ] = False,
    new_post_quantum_key: Annotated[
        bool,
        typer.Option(
            "--new-post-quantum-key",
            help="Create a new post-quantum key (ML-DSA-44 with Ed25519; OpenSSH 10.6+).",
        ),
    ] = False,
    no_passphrase: Annotated[
        bool, typer.Option(help="Don't protect a new key with a passphrase (not recommended).")
    ] = False,
    yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Approve the summary without asking.")
    ] = False,
) -> None:
    """Choose or make your signing key and link the public key to your ORCID iD."""
    root = config.data_dir()
    if config.load(root) is not None:
        raise ScienceCoveError(f"already set up ({config.config_path(root)})")
    if config.key_history(root):  # e.g. config.toml deleted to start over
        raise ScienceCoveError(f"found keys in {root / 'keys'}; move that folder to start over")
    if (key is not None) + new_key + new_security_key + new_post_quantum_key > 1:
        raise ScienceCoveError(
            "choose only one of --key, --new-key, --new-security-key and --new-post-quantum-key"
        )
    if orcid is None:
        orcid_id, profile = _ask_orcid(yes)
    else:
        orcid_id = parse_orcid(orcid)
        profile = _lookup(orcid_id)
    if key is not None:
        choice: Path | _NewKey = key
    elif new_security_key:
        choice = _NewKey("ed25519-sk")
    elif new_post_quantum_key:
        choice = _NewKey("mldsa44-ed25519")
    elif new_key:
        choice = _NewKey("ed25519")
    else:
        choice = _choose_key()

    # Nothing is created or saved until the user approves everything at once.
    typer.echo(f"\nORCID iD     {orcid_id}")
    _show_profile(profile)
    if isinstance(choice, _NewKey):
        typer.echo(f"Key          {_NEW_KEYS[choice.key_type][0]}, saved in {root / 'keys'}")
    else:
        choice = choice.resolve()
        typer.echo(f"Key          {choice}  {key_fingerprint(choice)}")  # checks it first
    if not yes:
        typer.confirm("Use this ORCID record and key?", default=profile is not None, abort=True)

    adopted = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")  # now that it's approved
    folder = config.key_folder(root, adopted)
    created = isinstance(choice, _NewKey) and not folder.exists()  # only ever remove our own
    try:
        if isinstance(choice, _NewKey):
            generate_key(folder / "key", choice.key_type, empty_passphrase=no_passphrase)
            choice = (folder / "key").resolve()
        key_id = key_fingerprint(choice)

        # Signing the key statement also proves the key works before anything is saved.
        # The full public key comes from the signature, as ssh-keygen and Git read it.
        statement = key_statement(orcid_id, key_id, adopted)
        signature = sign(statement, KEY_NAMESPACE, choice)
        adopted_key = Key(signature_public_key(signature), adopted)
        if fingerprint(adopted_key.public_key) != key_id or not verify(
            statement, signature, KEY_NAMESPACE, adopted_key.public_key
        ):
            raise ScienceCoveError(f"{choice} signed, but not as {key_id}")
        # Verifiers check more than ssh-keygen does, e.g. that a security key was touched.
        if not sshsig.verify(statement, signature, KEY_NAMESPACE, adopted_key.public_key):
            hint = (
                " (a security key must require a touch: don't make it with -O no-touch-required)"
                if adopted_key.public_key.startswith("sk-")
                else ""
            )
            raise ScienceCoveError(f"{choice} makes signatures Science Cove can't accept{hint}")
        key_statement_cove = make_cove(Cove(statement, signature))
    except BaseException:  # including Ctrl-C at a passphrase or touch prompt
        if created:
            shutil.rmtree(folder, ignore_errors=True)  # don't leave an unused private key
        raise
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "key.pub").write_text(adopted_key.public_key + "\n", encoding="ascii")
    statement_file = folder / config.KEY_STATEMENT
    statement_file.write_bytes(key_statement_cove)  # written last: marks the key added
    config.save(root, config.Config(orcid_id, choice))
    stamped = config.update_proofs(root)[statement_file] is not None

    _heading("Your Science Cove configuration")
    _orcid_line(orcid_id, profile)
    typer.echo(f"Key          {choice}")
    typer.echo(f"Fingerprint  {key_id}")
    timestamp = "pending (usually finalized within a few hours)" if stamped else "not yet"
    typer.echo(f"Timestamp    {timestamp}")
    if not stamped:
        typer.echo(
            "\nWarning: couldn't reach the timestamp calendars; the key statement will be"
            " timestamped the next time proofs are updated.",
            err=True,
        )
    _print_bio_instructions(config.key_history(root))


def _ask_orcid(yes: bool) -> tuple[str, Profile | None]:
    """Ask for an ORCID iD until it's valid and, unless ``yes``, the user confirms it."""
    while True:
        try:
            orcid_id = parse_orcid(typer.prompt("Your ORCID iD"))
            profile = _lookup(orcid_id)
        except InvalidOrcidError as e:
            typer.echo(f"{e}; try again.", err=True)
            continue
        _show_profile(profile)
        question = "Is this you?" if profile else "Continue without checking?"
        if yes or typer.confirm(question, default=profile is not None):
            return orcid_id, profile


def _lookup(orcid_id: str) -> Profile | None:
    """The public profile, or None (with a warning) if ORCID can't be reached."""
    try:
        return fetch_profile(orcid_id)
    except OrcidUnreachableError as e:
        typer.echo(f"Warning: {e}, so {orcid_id} can't be checked.", err=True)
        return None


def _show_profile(profile: Profile | None) -> None:
    if profile is None:
        typer.echo("Name         (couldn't check: ORCID unreachable)")
    else:
        typer.echo(f"Name         {profile.name or '(not public)'}")
        typer.echo(f"Affiliation  {', '.join(profile.employers) or '(none public)'}")


# The keys init can create, in menu order: what each is, and a note for the menu.
_NEW_KEYS: dict[NewKeyType, tuple[str, str]] = {
    "ed25519": ("new key", "recommended"),
    "ed25519-sk": ("new key on a security key", "e.g. YubiKey"),
    "mldsa44-ed25519": ("new post-quantum key", "ML-DSA-44 with Ed25519; needs OpenSSH 10.6+"),
}


def _choose_key() -> Path | _NewKey:
    """Ask which key to use: a new one, one in ~/.ssh, or a path."""
    files = find_keys(Path.home() / ".ssh")

    choices = [f"Create a {kind} ({note})" for kind, note in _NEW_KEYS.values()]
    choices += [f"{path}  {_describe(public_key)}" for path, public_key in files]
    choices.append("Enter a path")
    typer.echo("Which key should Science Cove use?")
    for number, choice in enumerate(choices, start=1):
        typer.echo(f"  {number}. {choice}")
    number: int = typer.prompt("Key", default=1, type=int)
    if not 1 <= number <= len(choices):
        raise ScienceCoveError(f"there is no choice {number}")

    if number <= len(_NEW_KEYS):
        return _NewKey(list(_NEW_KEYS)[number - 1])
    if (index := number - len(_NEW_KEYS) - 1) < len(files):
        return files[index][0]
    path: Path = typer.prompt("Path to a private key or security-key handle", type=Path)
    return path.expanduser()


def _describe(public_key: str) -> str:
    if public_key.startswith("sk-"):
        return fingerprint(public_key) + "  (security key)"
    if public_key.startswith("ssh-mldsa"):
        return fingerprint(public_key) + "  (post-quantum)"
    return fingerprint(public_key)


@app.command()
def status() -> None:
    """Check your setup, and finalize timestamps that are ready.

    Exit code 0: all good; 1: something needs fixing; 2: waiting (a timestamp is
    pending or ORCID couldn't be reached).
    """
    root = config.data_dir()
    settings = config.load(root)
    history = config.key_history(root)
    if settings is None or not history:
        raise ScienceCoveError("Not set up yet; run `sci-cove init`")
    current = fingerprint(history[0].public_key)
    problems = waiting = 0
    comparison: list[str] = []

    try:
        profile = fetch_profile(settings.orcid)
        listed = fetch_listed_keys(settings.orcid)
    except OrcidUnreachableError as e:
        profile, bio = None, f"couldn't check ({e})"
        waiting += 1
    except InvalidOrcidError as e:
        profile, bio = None, f"PROBLEM: {e}"
        problems += 1
    else:
        # The bio must list exactly the keys in the keys folder, each with its status.
        on_disk = {fingerprint(k.public_key): k.replaced for k in history}
        if listed != on_disk:
            bio = "PROBLEM: doesn't match your keys (differences marked *)"
            problems += 1
            rows = [["", "Key", "On disk", "In ORCID bio"]]
            for k in [*on_disk, *(k for k in listed if k not in on_disk)]:
                disk, orcid = _key_state(on_disk, k), _key_state(listed, k)
                rows.append(["" if disk == orcid else "*", k, disk, orcid])
            comparison = [
                *_table(rows),
                "Paste the text from `sci-cove orcid` into your ORCID bio and set its",
                "visibility to Everyone.",
            ]
        else:
            bio = "lists your keys correctly"

    try:
        key = settings.key if key_fingerprint(settings.key) == current else None
        key_line = str(settings.key) if key else f"PROBLEM: {settings.key} is a different key"
    except InvalidKeyError as e:
        key, key_line = None, f"PROBLEM: {e}"
    problems += key is None

    statement_file = config.key_folder(root, history[0].adopted) / config.KEY_STATEMENT
    try:
        blocks = config.update_proofs(root)[statement_file]
        proof = parse_cove(statement_file.read_bytes()).proof
        when = confirmed_time(proof) if blocks and proof else None
    except (InvalidCoveError, TimestampError) as e:
        timestamp = f"PROBLEM: {e}"
        problems += 1
    else:
        if blocks is None:
            timestamp = "not yet (couldn't reach the timestamp calendars)"
        elif not blocks:
            timestamp = "pending (usually finalized within a few hours)"
        elif when is None:
            timestamp = "finalized, but couldn't be checked (explorers unreachable)"
        else:
            timestamp = f"finalized at {when:%Y-%m-%d %H:%M} UTC (± 2 hours)"
        waiting += when is None

    _heading("Your Science Cove status")
    _orcid_line(settings.orcid, profile)
    typer.echo(f"Key          {key_line}")
    typer.echo(f"Fingerprint  {current}")
    typer.echo(f"ORCID bio    {bio}")
    for line in comparison:
        typer.echo(f"  {line}")
    typer.echo(f"Timestamp    {timestamp}")
    if problems or waiting:
        raise typer.Exit(1 if problems else 2)


def _table(rows: list[list[str]]) -> list[str]:
    """``rows`` (the first is the header) as a table with ASCII rules."""
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    rule = "+" + "+".join("-" * (width + 2) for width in widths) + "+"
    lines = [
        "| " + " | ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)) + " |"
        for row in rows
    ]
    return [rule, lines[0], rule, *lines[1:], rule]


def _key_state(keys: dict[str, str | None], key: str) -> str:
    if key not in keys:
        return "missing"
    replaced = keys[key]
    return f"replaced {replaced}" if replaced else "active"


def _orcid_line(orcid_id: str, profile: Profile | None) -> None:
    known = [profile.name or "", ", ".join(profile.employers)] if profile else []
    who = " - ".join(part for part in known if part)  # left out if unknown
    typer.echo(f"ORCID iD     {orcid_id}" + (f" ({who})" if who else ""))


@app.command("orcid")
def orcid_command() -> None:
    """Print the text to paste into your ORCID biography."""
    root = config.data_dir()
    if config.load(root) is None:
        raise ScienceCoveError("Not set up yet; run `sci-cove init`")
    _print_bio_instructions(config.key_history(root))


def _print_bio_instructions(keys: Sequence[Key]) -> None:
    _heading("Add your key to your ORCID record")
    typer.echo(
        "Anyone checking your signed work looks at your ORCID record to confirm the key is\n"
        "yours. Paste the text below into your ORCID biography (https://orcid.org/my-orcid)\n"
        "and set its visibility to Everyone. Then run `sci-cove status`, which verifies the\n"
        "setup was done correctly.\n"
    )
    typer.echo(gen_bio_key_text(keys))


def _heading(title: str) -> None:
    typer.echo(f"\n{title}\n{'-' * len(title)}")  # plain ASCII: works in any terminal


def main() -> None:
    try:
        app()
    except ScienceCoveError as e:
        typer.echo(f"Error: {e}", err=True)
        raise SystemExit(1) from None
