"""The ``sci-cove`` command line. The only module allowed to print or exit."""

# First, before anything that may connect is imported: see that module.
from scicove.cli import _system_certificates  # noqa: F401  # pyright: ignore[reportUnusedImport]

# isort: split
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import traceback
import unicodedata
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated

import typer

from scicove import __version__, config, sshsig, works
from scicove.cove import Cove, InvalidCoveError, cove_name, make_cove, parse_cove
from scicove.errors import ScienceCoveError
from scicove.find import MAX_COVE_BYTES, Pair, find
from scicove.keys import (
    InvalidKeyError,
    Key,
    NewKeyType,
    find_keys,
    fingerprint,
    generate_key,
    key_fingerprint,
    key_statement,
)
from scicove.orcid import (
    UNREADABLE,
    InvalidOrcidError,
    OrcidLockedError,
    OrcidUnreachableError,
    Profile,
    fetch_listed_keys,
    fetch_person,
    fetch_profile,
    gen_bio_key_text,
    parse_orcid,
)
from scicove.records import (
    CONTENT_DOI,
    IN_REPLY_TO_DOI,
    InvalidRecordError,
    Record,
    file_sha256,
    make_record,
    parse_doi,
    parse_record,
)
from scicove.signing import KEY_NAMESPACE, WORK_NAMESPACE, sign, signature_public_key, verify
from scicove.timestamps import (
    Block,
    TimestampError,
    bitcoin_blocks,
    confirmed_time,
    fetch_blocks,
    upgrade,
)
from scicove.verify import Bio, Outcome, Report, Result, needs, signer
from scicove.verify import verify as verify_cove

_WAIT_SECONDS = 120  # how often `sign --wait` asks the calendars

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


# The options init and replace-key share, for choosing the key to adopt.
_KeyFile = Annotated[
    Path | None,
    typer.Option(
        exists=True,
        dir_okay=False,
        help="Use this private key or security-key handle instead of choosing.",
    ),
]
_NewKeyFlag = Annotated[
    bool, typer.Option("--new-key", help="Create a new key instead of choosing.")
]
_NewSecurityKeyFlag = Annotated[
    bool,
    typer.Option(
        "--new-security-key",
        help="Create a new key on a security key (e.g. YubiKey) instead of choosing.",
    ),
]
_NewPostQuantumKeyFlag = Annotated[
    bool,
    typer.Option(
        "--new-post-quantum-key",
        help="Create a new post-quantum key (ML-DSA-44 with Ed25519; OpenSSH 10.6+).",
    ),
]
_NoPassphrase = Annotated[
    bool,
    typer.Option(
        "--no-passphrase",  # named, or Typer adds a --no-no-passphrase to turn it off
        help="Don't protect a new key with a passphrase (not recommended).",
    ),
]
_Yes = Annotated[bool, typer.Option("--yes", "-y", help="Approve the summary without asking.")]


@app.command()
def init(
    orcid: Annotated[
        str | None, typer.Option(help="e.g. 0000-0002-1825-0097; asked for if not given.")
    ] = None,
    key: _KeyFile = None,
    new_key: _NewKeyFlag = False,
    new_security_key: _NewSecurityKeyFlag = False,
    new_post_quantum_key: _NewPostQuantumKeyFlag = False,
    no_passphrase: _NoPassphrase = False,
    yes: _Yes = False,
) -> None:
    """Choose or make your signing key and link the public key to your ORCID iD."""
    root = config.data_dir()
    if config.load(root) is not None:
        raise ScienceCoveError(
            f"already set up ({config.config_path(root)}); to use another key, run "
            "`sci-cove replace-key`"
        )
    if config.key_history(root):  # e.g. config.toml deleted to start over
        raise ScienceCoveError(f"found keys in {root / 'keys'}; move that folder to start over")
    option = _key_option(key, new_key, new_security_key, new_post_quantum_key)
    if orcid is None:
        orcid_id, profile = _ask_orcid(yes)
    else:
        orcid_id = parse_orcid(orcid)
        profile = _lookup(orcid_id)
    choice = option if option is not None else _choose_key()

    # Nothing is created or saved until the user approves everything at once.
    typer.echo(f"\nORCID iD     {orcid_id}")
    _show_profile(profile)
    choice = _show_key("Key", root, choice)
    if not yes:
        typer.confirm("Use this ORCID record and key?", default=profile is not None, abort=True)

    key_path, key_id, stamped = _adopt_key(root, orcid_id, choice, no_passphrase)
    _heading("Your Science Cove configuration")
    _orcid_line(orcid_id, profile)
    typer.echo(f"Key          {key_path}")
    typer.echo(f"Fingerprint  {key_id}")
    _key_timestamp(stamped)
    _print_bio_instructions(config.key_history(root))


@app.command("replace-key")
def replace_key(
    key: _KeyFile = None,
    new_key: _NewKeyFlag = False,
    new_security_key: _NewSecurityKeyFlag = False,
    new_post_quantum_key: _NewPostQuantumKeyFlag = False,
    since: Annotated[
        str | None,
        typer.Option(
            metavar="TIME",
            help="If the old key was lost or stolen: when, as far as you know, e.g. 2026-12-10 "
            "or 2026-12-10T09:00:00Z (UTC). What it signed from then on won't count. "
            "Default: now.",
        ),
    ] = None,
    no_passphrase: _NoPassphrase = False,
    yes: _Yes = False,
) -> None:
    """Replace your signing key, e.g. if it was lost or stolen, or to move to a security key.

    What the old key signed and timestamped before it was replaced still counts. Your
    ORCID bio then lists both keys, the old one marked replaced.
    """
    root = config.data_dir()
    settings = config.load(root)
    history = config.key_history(root)
    if settings is None or not history:
        raise ScienceCoveError("Not set up yet; run `sci-cove init`")
    option = _key_option(key, new_key, new_security_key, new_post_quantum_key)
    replaced_at = _since(since) if since is not None else None
    choice = option if option is not None else _choose_key()

    # Nothing is created or saved until the user approves everything at once.
    old_id = fingerprint(history[0].public_key)
    typer.echo(f"\nORCID iD     {settings.orcid}")
    typer.echo(f"Old key      {old_id}, replaced {replaced_at or 'now'}")
    choice = _show_key("New key", root, choice)
    if isinstance(choice, Path) and key_fingerprint(choice) in {
        fingerprint(k.public_key) for k in history
    }:
        raise ScienceCoveError(f"{choice} is a key you've used before; choose a new one")
    replaced = {fingerprint(k.public_key): k.replaced for k in history}
    when = replaced_at or _now()
    at_risk = _late_works(root, "", {**replaced, old_id: when}, unfinalized=True)  # "": no key
    if at_risk:
        typer.echo(
            "\nThese works were signed with your old key, and may not count once it's replaced:"
            "\ntheir timestamps aren't finalized yet, or they were signed within 2 hours of"
            f"\n{replaced_at or 'now'} or later."
        )
        for work in at_risk:
            typer.echo(f"  {_safe(_tilde(work.paths[-1]))}")
        if replaced_at is None:
            typer.echo(
                "Unless your key was lost or stolen, you could wait until `sci-cove status` shows"
                "\nthem finalized, and replace it then."
            )
    if not yes:
        typer.confirm("Replace your key?", default=not at_risk, abort=True)

    key_path, key_id, stamped = _adopt_key(
        root, settings.orcid, choice, no_passphrase, history[0], replaced_at
    )
    history = config.key_history(root)
    _heading("Your new key")
    typer.echo(f"Key          {key_path}")
    typer.echo(f"Fingerprint  {key_id}")
    _key_timestamp(stamped)
    _print_bio_instructions(history)
    replaced = {fingerprint(k.public_key): k.replaced for k in history}
    late = _late_works(root, key_id, replaced)
    if late:
        typer.echo(
            "Then sign these works again with your new key, as the old signatures can't count:"
        )
        for work in late:
            typer.echo(f"  sci-cove sign {_safe(_for_shell(work.paths[-1]))}")
    if len(late) < len(at_risk):
        typer.echo(
            "`sci-cove status` finalizes the other timestamps, and `sci-cove verify` then shows"
            "\nwhether they count."
        )


def _key_option(
    key: Path | None, new_key: bool, new_security_key: bool, new_post_quantum_key: bool
) -> Path | _NewKey | None:
    """The key the options ask for, or None to ask the user."""
    if (key is not None) + new_key + new_security_key + new_post_quantum_key > 1:
        raise ScienceCoveError(
            "choose only one of --key, --new-key, --new-security-key and --new-post-quantum-key"
        )
    if key is not None:
        return key
    if new_security_key:
        return _NewKey("ed25519-sk")
    if new_post_quantum_key:
        return _NewKey("mldsa44-ed25519")
    return _NewKey("ed25519") if new_key else None


def _show_key(label: str, root: Path, choice: Path | _NewKey) -> Path | _NewKey:
    """Show the key about to be adopted, and return it, with a file's path resolved."""
    if isinstance(choice, _NewKey):
        typer.echo(f"{label:<13}{_NEW_KEYS[choice.key_type][0]}, saved in {root / 'keys'}")
        return choice
    choice = choice.resolve()
    typer.echo(f"{label:<13}{choice}  {key_fingerprint(choice)}")  # checks it first
    return choice


def _since(text: str) -> str:
    """``--since`` as a UTC time, e.g. 2026-12-10T09:00:00Z. A date alone means its start,
    the earlier the safer."""
    text = text.strip()
    try:
        moment: datetime | None = datetime.fromisoformat(text)
    except ValueError:
        moment = None
    date_only = re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text) is not None
    if moment is None or (moment.tzinfo is None and not date_only):
        raise ScienceCoveError(
            f"--since {text!r} isn't a date or a UTC time; e.g. 2026-12-10 or 2026-12-10T09:00:00Z"
        )
    moment = moment.replace(tzinfo=moment.tzinfo or UTC).astimezone(UTC)
    if moment > datetime.now(UTC):
        raise ScienceCoveError(f"--since {text!r} is in the future")
    return f"{moment:%Y-%m-%dT%H:%M:%SZ}"


def _adopt_key(
    root: Path,
    orcid_id: str,
    choice: Path | _NewKey,
    no_passphrase: bool,
    replacing: Key | None = None,
    since: str | None = None,
) -> tuple[Path, str, bool]:
    """Make the key if it's new, sign and save its key statement, and point config.toml at
    it. If ``replacing`` (the current key), that key's replaced time is recorded first:
    ``since``, or else the new key's adoption. Returns the private key, its fingerprint,
    and whether the key statement could be timestamped."""
    config.make_data_dir(root)  # before the key folder is made inside it
    adopted = _now()  # now that it's approved
    while replacing is not None and adopted <= replacing.adopted:  # each key in its own second
        time.sleep(0.1)
        adopted = _now()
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
    if replacing is not None:  # read only once the new key's statement exists
        config.set_replaced(config.key_folder(root, replacing.adopted), since)
    statement_file = folder / config.KEY_STATEMENT
    statement_file.write_bytes(key_statement_cove)  # written last: marks the key added
    config.save(root, config.Config(orcid_id, choice))
    return choice, key_id, config.update_proof(statement_file) is not None


def _key_timestamp(stamped: bool) -> None:
    timestamp = "pending (usually finalized within a few hours)" if stamped else "not yet"
    typer.echo(f"Timestamp    {timestamp}")
    if not stamped:
        typer.echo(
            "\nWarning: couldn't reach the timestamp calendars; the key statement will be"
            " timestamped the next time proofs are updated.",
            err=True,
        )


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
    """The public profile, or None (with a warning) if ORCID can't be reached. Raises
    InvalidOrcidError if the iD has no usable record, including one ORCID has locked."""
    try:
        return fetch_profile(orcid_id)
    except OrcidLockedError as e:  # its bio can't be edited, so no key could be listed
        raise InvalidOrcidError(f"{e}, so its bio can't list a key yet") from e
    except OrcidUnreachableError as e:
        typer.echo(f"Warning: {e}, so {orcid_id} can't be checked.", err=True)
        return None


def _show_profile(profile: Profile | None) -> None:
    if profile is None:
        typer.echo("Name         (couldn't check: ORCID unreachable)")
    else:
        typer.echo(f"Name         {_safe(profile.name or '(not public)')}")
        typer.echo(f"Affiliation  {_safe(', '.join(profile.employers) or '(none public)')}")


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
    choices.append(
        "Enter the path to an existing private key."
        " Science Cove supports ed25519, ed25519-sk, or mldsa44-ed25519 keys."
    )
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

    Exit code 0: all good; 1: something needs fixing; 2: wrong usage; 3: waiting (a
    timestamp is pending, or ORCID couldn't be reached).
    """
    root = config.data_dir()
    settings = config.load(root)
    history = config.key_history(root)
    if settings is None or not history:
        raise ScienceCoveError("Not set up yet; run `sci-cove init`")
    if config.readable_by_others(root):  # as gpg warns about ~/.gnupg
        warning = f"other users can read {root}; to stop them, run `chmod 700 {root}`"
        typer.echo(f"Warning: {_safe(warning)}", err=True)
    current = fingerprint(history[0].public_key)
    problems = waiting = 0
    comparison: list[str] = []

    try:
        profile = fetch_profile(settings.orcid)
        listed = fetch_listed_keys(settings.orcid)
    except OrcidLockedError as e:  # for its owner, something to sort out with ORCID
        profile, bio = None, f"PROBLEM: {e}"
        problems += 1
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
            comparison = _table(rows)
            if UNREADABLE in listed.values():
                comparison += [
                    "Unreadable: the bio also mentions that key outside a well-formed key line,",
                    'e.g. in a mistyped "replaced" line.',
                ]
            comparison += [
                "",
                "To fix it, replace the Science Cove key list in your ORCID bio",
                "(https://orcid.org/my-orcid) with this, and set its visibility to Everyone:",
                "",
                *gen_bio_key_text(history).splitlines(),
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

    works_line, works_waiting, work_problems = _works_status(root, current)
    replaced = {fingerprint(k.public_key): k.replaced for k in history}
    work_problems += [
        f"{_tilde(work.paths[-1])} was signed with a replaced key, too late to count; once "
        "your ORCID bio lists your new key, sign it again"
        for work in _late_works(root, current, replaced)
    ]
    waiting += works_waiting
    problems += len(work_problems)

    _heading("Your Science Cove status")
    _orcid_line(settings.orcid, profile)
    typer.echo(f"Key          {key_line}")
    typer.echo(f"Fingerprint  {current}")
    typer.echo(f"ORCID bio    {bio}")
    for line in comparison:
        typer.echo(f"  {line}" if line else "")
    typer.echo(f"Timestamp    {timestamp}")
    if works_line is not None:
        typer.echo(f"Works        {works_line}")
    for problem in work_problems:
        typer.echo(f"  PROBLEM: {_safe(problem)}")
    if problems or waiting:
        raise typer.Exit(1 if problems else 3)


def _works_status(root: Path, current: str) -> tuple[str | None, bool, list[str]]:
    """Finalize signed works' timestamps (``current``: your current key's fingerprint, as
    ``works.update_proofs`` takes it). A summary line (None if nothing is signed), whether
    any is still waiting, and a problem for each damaged .cove file and each copy next to a
    work that couldn't be updated."""
    results, stale = works.update_proofs(root, current)
    if not results:
        return None, False, []
    problems = [f"{p}: {r}" for p, r in results.items() if isinstance(r, ScienceCoveError)]
    problems += [
        f"couldn't update {s.copy} ({s.error.strerror or s.error}), so it's behind; "
        f"copy {s.stored} over it before sharing it"
        for s in stale
    ]
    counts = Counter(map(_proof_state, results.values()))
    order = ("finalized", "pending", "not timestamped yet", "damaged")
    parts = ", ".join(f"{counts[state]} {state}" for state in order if counts[state])
    line = f"{len(results)} signed: {parts} (`sci-cove list` for details)"
    return line, bool(counts["pending"] or counts["not timestamped yet"]), problems


def _proof_state(result: list[int] | ScienceCoveError | None) -> str:
    """What ``works.update_proofs`` found for one .cove file, in words."""
    if isinstance(result, ScienceCoveError):
        return "damaged"
    if result is None:
        return "not timestamped yet"
    return "finalized" if result else "pending"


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
    if replaced == UNREADABLE:
        return "unreadable"
    return f"replaced {replaced}" if replaced else "active"


def _orcid_line(orcid_id: str, profile: Profile | None) -> None:
    known = [profile.name or "", ", ".join(profile.employers)] if profile else []
    who = " - ".join(part for part in known if part)  # left out if unknown
    typer.echo(f"ORCID iD     {orcid_id}" + (f" ({_safe(who)})" if who else ""))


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
    if len(keys) > 1:
        typer.echo(
            "Paste it in place of the list that's there now. Keep every key's line, including\n"
            "replaced ones: verifiers need them to check what those keys signed.\n"
        )
    typer.echo(gen_bio_key_text(keys))


@app.command("sign")
def sign_command(
    work: Annotated[
        Path,
        typer.Argument(
            exists=True,
            dir_okay=False,
            metavar="FILE",
            help="The file to sign.",
            show_default=False,
        ),
    ],
    in_reply_to: Annotated[
        str | None,
        typer.Option(
            "--in-reply-to",
            metavar="WORK",
            help="The work this replies to, e.g. the paper a review is of: its file or SHA-256.",
        ),
    ] = None,
    in_reply_to_doi: Annotated[
        str | None,
        typer.Option(
            "--in-reply-to-doi",
            metavar="DOI",
            help="The DOI of the work this replies to, so readers can find it: bare, as "
            "doi:10.…, or as a doi.org link. Verifiers show it but can't check it.",
        ),
    ] = None,
    content_doi: Annotated[
        str | None,
        typer.Option(
            "--content-doi",
            metavar="DOI",
            help="The DOI this file will be published under, if you have it already, e.g. one "
            "reserved on Zenodo: bare, as doi:10.…, or as a doi.org link. Verifiers show it but "
            "can't check it.",
        ),
    ] = None,
    replace_signature: Annotated[
        bool,
        typer.Option(
            "--replace",
            help="Sign again if you already signed this file differently, e.g. with another "
            "--in-reply-to or DOI, replacing that signature.",
        ),
    ] = False,
    wait: Annotated[
        bool,
        typer.Option(
            "--wait",
            help="Wait for the timestamp to finalize (usually within a few hours), e.g. "
            "before publishing the file or hosting it anywhere permanently.",
        ),
    ] = False,
) -> None:
    """Sign and timestamp a file, writing FILE.<ORCID>.cove next to it.

    The .cove file can be shared right away, but wait for the timestamp to finalize
    (usually within a few hours) before publishing the file or hosting it anywhere
    permanently. `sci-cove status` shows when it has finalized, or use --wait.

    Exit code 0: signed (or signed before); 1: not signed; 2: wrong usage; 3: signed,
    but the timestamp calendars couldn't be reached yet (`sci-cove status` retries).
    """
    root = config.data_dir()
    settings = config.load(root)
    history = config.key_history(root)
    if settings is None or not history:
        raise ScienceCoveError("Not set up yet; run `sci-cove init`")
    orcid, current = settings.orcid, history[0].public_key
    if key_fingerprint(settings.key) != fingerprint(current):
        raise ScienceCoveError(f"{settings.key} isn't your current key; run `sci-cove status`")
    if work.suffix == ".cove":
        raise ScienceCoveError(f"{work} is a .cove file; sign the work it's for")
    reply = _reply_sha256(in_reply_to) if in_reply_to is not None else None
    given = {CONTENT_DOI: content_doi, IN_REPLY_TO_DOI: in_reply_to_doi}
    hints = tuple((name, parse_doi(doi)) for name, doi in sorted(given.items()) if doi is not None)
    _check_bio(orcid, current)

    # What's there already: in the store (one .cove file per iD), and next to the file.
    sha256 = file_sha256(work)
    asked = Record(orcid, sha256, reply, hints)
    statement = make_record(asked)
    folder = works.works_dir(root) / sha256
    previous = works.read_work(folder)
    new_name = cove_name(previous.file if previous else work.name, orcid)
    stored = next(iter(sorted(folder.glob(f"*.{orcid}.cove"))), folder / new_name)
    signed = previous.signed if previous else None
    replaced = {fingerprint(k.public_key): k.replaced for k in history}
    stored_state = _state(stored, statement, current, signed, replaced)
    if stored_state == "other" and not replace_signature:
        raise ScienceCoveError(_conflict(stored, asked))
    beside = work.parent / cove_name(work.name, orcid)
    beside_state = _state(beside, statement, current, signed, replaced)
    if beside_state == "other" and _kept_in_store(root, beside):
        beside_state = "earlier"  # e.g. for the file before it was edited: safe to replace
    if beside_state == "other":
        raise ScienceCoveError(f"{beside} holds a different signed record; move it to sign {work}")

    signed_now = stored_state != "same"  # never sign again: the first timestamp must stand
    if signed_now:
        _sign_into_store(root, work, statement, settings.key, current, stored)
    # Recorded before stamping, which can take a while: if that's interrupted, `status`
    # still finds the work and stamps it.
    record = previous or works.Work(folder, work.name, _now(), ())
    if signed_now:  # e.g. with --replace: the date of the signature that's there now
        record = replace(record, signed=_now())
    path = str(work.absolute())  # as given: its .cove file goes next to this path
    if path not in record.paths:
        record = replace(record, paths=(*record.paths, path))
    works.write_work(record)
    if parse_cove(stored.read_bytes()).proof is None:  # finishing a proof is `status`'s job
        config.update_proof(stored)  # so this only stamps
    written, shared = _put_beside(beside, stored, beside_state in ("missing", "stale", "earlier"))
    if stored_state == "other":
        written += " It replaces your earlier signature of this file: if you shared that one,"
        written += " copies elsewhere stay valid."
    elif beside_state == "earlier":
        written += " (The one for the earlier version is kept in the works store.)"

    if not record.copied:
        typer.echo(
            f"Warning: {work.name} is over COVE_MAX_COPY_MB, so it wasn't copied into the store. "
            "Keep it unchanged: verifying needs these exact bytes.",
            err=True,
        )
    what = "Signed" if signed_now else f"Already signed on {record.signed[:10]}:"
    typer.echo(f"{what} {_safe(work.name)} (SHA-256 {sha256[:12]}…).")
    typer.echo(_safe(written))
    blocks = works.claimed_blocks(shared)
    if wait and not blocks:
        typer.echo(
            "Waiting for the timestamp to finalize, usually within a few hours (Ctrl-C stops"
            " waiting; `sci-cove status` finishes it later)..."
        )
        try:
            while not blocks:
                time.sleep(_WAIT_SECONDS)
                blocks = config.update_proof(stored)
        except KeyboardInterrupt:  # it's signed all the same: say what to do with it
            typer.echo("Stopped waiting.")
        if stored.read_bytes() != shared:  # its proof moved on while waiting
            written, _ = _put_beside(beside, stored, replaceable=False)
            typer.echo(_safe(written))
    typer.echo(_timestamp_advice(blocks))
    if blocks is None:
        raise typer.Exit(3)


def _timestamp_advice(blocks: list[int] | None) -> str:
    """What to do with a .cove file whose proof claims ``blocks``."""
    if blocks is None:
        return (
            "Not timestamped yet: the calendars couldn't be reached. Don't share the .cove "
            "file until `sci-cove status` has timestamped it."
        )
    if blocks:
        return "The timestamp is finalized: ready to share and to publish."
    return (
        "The .cove file can be shared right away, but wait for the timestamp to finalize\n"
        "(usually within a few hours) before publishing the file or hosting it anywhere\n"
        "permanently. `sci-cove status` shows when it has finalized."
    )


def _sign_into_store(
    root: Path, work: Path, statement: bytes, key: Path, public_key: str, cove_file: Path
) -> None:
    """Copy ``work`` into the store, sign ``statement`` and write ``cove_file`` (no proof
    yet). If anything fails, even Ctrl-C at a passphrase or touch prompt, a store folder
    made here is removed."""
    folder = cove_file.parent
    created = not folder.exists()
    try:
        works.store(root, work, folder.name)
        signature = sign(statement, WORK_NAMESPACE, key)
        if not sshsig.verify(statement, signature, WORK_NAMESPACE, public_key):
            raise ScienceCoveError(f"{key} made a signature verifiers would reject")
        config.write_atomic(cove_file, make_cove(Cove(statement, signature)))
    except BaseException:
        if created:
            shutil.rmtree(folder, ignore_errors=True)
        raise


def _put_beside(beside: Path, stored: Path, replaceable: bool) -> tuple[str, bytes]:
    """Copy the ``stored`` .cove file to ``beside``, next to the work, if what's there is
    ``replaceable`` or the stored one is further along. Says what happened, and returns the
    .cove file to share: whichever of the two is further along."""
    data = stored.read_bytes()
    shown = beside.absolute()
    try:
        old = beside.read_bytes() if beside.exists() else b""
        if old != data and (replaceable or works.further_along(data, old)):
            config.write_atomic(beside, data)
            return f"Wrote {shown}.", data
    except OSError as e:
        return f"Couldn't write {shown} ({e.strerror or e}); it's in {stored.parent}.", data
    if works.same_signature(old, data):
        return f"{shown} is already there.", old if works.further_along(old, data) else data
    return f"Left {shown} as it is: it holds another signature of this file.", data


def _reply_sha256(text: str) -> str:
    """The SHA-256 of the work replied to: given as one, or the hash of a file."""
    if re.fullmatch(r"[0-9a-fA-F]{64}", text):
        return text.lower()
    path = Path(text).expanduser()
    if path.is_file():
        return file_sha256(path)
    raise ScienceCoveError(f"--in-reply-to {text!r} is neither a file nor a SHA-256")


def _check_bio(orcid: str, public_key: str) -> None:
    """Refuse to sign with a key verifiers wouldn't accept: one not listed as active in the
    ORCID bio. If ORCID can't be reached, warn and go on: verifiers check the bio anyway."""
    key = fingerprint(public_key)
    try:
        _, listed = fetch_person(orcid)
    except OrcidUnreachableError as e:
        typer.echo(f"Warning: {_safe(e)}, so your ORCID bio wasn't checked.", err=True)
        return
    if key not in listed:
        raise ScienceCoveError(
            f"your ORCID bio doesn't list your key {key}, so verifiers would reject the "
            "signature. Add it (`sci-cove orcid` prints the text), then sign"
        )
    if listed[key] == UNREADABLE:
        raise ScienceCoveError(
            f"your ORCID bio also mentions your key {key} outside a well-formed key line (e.g. "
            "a mistyped \"replaced\" line), so verifiers can't tell whether it's still yours. "
            "Fix the bio (`sci-cove orcid` prints the list), then sign"
        )
    if listed[key] is not None:
        raise ScienceCoveError(
            f"your ORCID bio says your key {key} was replaced {listed[key]}; signatures made "
            "with it now don't count. Run `sci-cove status`"
        )


def _kept_in_store(root: Path, cove_file: Path) -> bool:
    """Whether the works store holds the same signature as ``cove_file``, with a timestamp
    at least as far along, so replacing it loses nothing."""
    try:
        data = cove_file.read_bytes()
        signed_for = parse_record(parse_cove(data).statement).content_sha256
    except (OSError, InvalidCoveError, InvalidRecordError):
        return False
    kept = (c.read_bytes() for c in (works.works_dir(root) / signed_for).glob("*.cove"))
    return any(works.same_signature(k, data) and not works.further_along(data, k) for k in kept)


def _state(
    cove_file: Path,
    statement: bytes,
    current_key: str,
    signed: str | None,
    replaced: Mapping[str, str | None],
) -> str:
    """How ``cove_file`` relates to the record about to be signed: "missing"; "same" (that
    record, validly signed); "stale" (that record, but its signature doesn't verify, or it
    was made with a replaced key too late to count, ``_too_late``: either way it's signed
    again); or "other". ``signed`` and ``replaced`` are as ``_too_late`` takes them."""
    try:
        cove = parse_cove(cove_file.read_bytes())
    except FileNotFoundError:
        return "missing"
    except (OSError, InvalidCoveError):  # e.g. unreadable, or a folder
        return "other"
    if cove.statement != statement:
        return "other"
    try:
        signer_key = signature_public_key(cove.signature)
        if not sshsig.verify(cove.statement, cove.signature, WORK_NAMESPACE, signer_key):
            return "stale"  # damaged or tampered with
    except ScienceCoveError:
        return "stale"
    if _too_late(cove, signed, fingerprint(current_key), replaced):
        return "stale"
    return "same"


_UNCERTAINTY = timedelta(hours=2)  # how far a Bitcoin block's time may be off, as verify allows


def _too_late(
    cove: Cove,
    signed: str | None,
    current: str,
    replaced: Mapping[str, str | None],
    *,
    unfinalized: bool = False,
) -> bool:
    """Whether ``cove``, one of yours, was signed with a key other than the ``current`` one
    too late to count, as far as can be told offline, so it should be signed again with the
    current key: it was never timestamped, so a timestamp now would date it after the key
    was replaced; or it was ``signed`` (the time in work.toml) less than 2 hours before the
    key was replaced, or later. ``replaced``: your keys' replaced times, by fingerprint.

    A pending one signed earlier is kept: its Bitcoin block may well be in time, and
    replacing it would lose that date. `status` finalizes it, and verify judges it. With
    ``unfinalized``, it counts as too late as well: for warning before replacing a key."""
    try:
        signer = fingerprint(signature_public_key(cove.signature))
        finalized = cove.proof is not None and bool(bitcoin_blocks(cove.proof))
    except ScienceCoveError:
        return False  # damaged: dealt with elsewhere
    if signer == current:
        return False
    if cove.proof is None or (unfinalized and not finalized):
        return True
    end = replaced.get(signer)
    if end is None or signed is None:
        return False
    try:
        return _utc(signed) > _utc(end) - _UNCERTAINTY
    except ValueError:  # a damaged work.toml
        return False


def _utc(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def _late_works(
    root: Path, current: str, replaced: Mapping[str, str | None], *, unfinalized: bool = False
) -> list[works.Work]:
    """Your stored works whose .cove file is ``_too_late``, oldest first."""
    late: list[works.Work] = []
    for work in works.works(root):
        for cove_file in sorted(work.folder.glob("*.cove")):
            try:
                cove = parse_cove(cove_file.read_bytes())
            except (OSError, InvalidCoveError):
                continue  # `status` reports it
            if _too_late(cove, work.signed, current, replaced, unfinalized=unfinalized):
                late.append(work)
                break
    return sorted(late, key=lambda work: work.signed)


def _conflict(existing: Path, asked: Record) -> str:
    """Why the stored .cove file ``existing`` stops this file being signed as ``asked``."""
    try:
        record = parse_record(parse_cove(existing.read_bytes()).statement)
    except (OSError, InvalidCoveError, InvalidRecordError):
        return f"{existing} is unreadable or damaged; add --replace to sign again"
    reply = record.in_reply_to_sha256
    if reply != asked.in_reply_to_sha256:
        was = f"as a reply to {reply[:12]}…" if reply else "without --in-reply-to"
    else:
        said = ", ".join(f"{name} {value}" for name, value in record.hints)
        was = f"with {said}" if said else "without a DOI"
    return f"you already signed this file {was}; to sign it as asked instead, add --replace"


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@app.command("list")
def list_command(
    text: Annotated[
        str | None, typer.Argument(help="Only files whose path contains this.", show_default=False)
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print the list as JSON.")] = False,
) -> None:
    """List your signed works by the file they were signed from, newest first.

    Works offline: "finalized" is what the timestamp proof claims; `sci-cove
    verify` checks it.
    """
    root = config.data_dir()
    history = config.key_history(root)
    current = fingerprint(history[0].public_key) if history else None
    replaced = {fingerprint(k.public_key): k.replaced for k in history}
    found = [
        (path, work, *_work_state(work, current, replaced))
        for work in works.works(root)
        for path in work.paths
        if text is None or text in path
    ]
    found.sort(key=lambda row: row[1].signed, reverse=True)  # newest first...
    found.sort(key=lambda row: row[0])  # ...within each path (the sort is stable)
    if as_json:
        rows = [
            {
                "path": path,
                "sha256": work.sha256,
                "signed": work.signed,
                "state": state,
                "bitcoin_blocks": blocks,
                "copied": work.copied,
            }
            for path, work, state, blocks in found
        ]
        typer.echo(
            json.dumps({"version": _JSON_VERSION, "works": rows}, indent=2, ensure_ascii=True)
        )
        return
    if not found:
        typer.echo("No signed works" + (f" matching {_safe(text)!r}" if text else "") + ".")
        return
    last = None
    for path, work, state, _ in found:
        if path != last:
            typer.echo(_safe(_tilde(path)))
            last = path
        typer.echo(f"  {work.signed[:10]}  {work.sha256[:12]}…  {state}")


def _tilde(path: str) -> str:
    """``path``, with ~ for the home folder if it's in it."""
    home = Path.home()
    return str("~" / Path(path).relative_to(home)) if Path(path).is_relative_to(home) else path


def _for_shell(path: str) -> str:
    """``path`` quoted to paste into a shell: on Windows as cmd and PowerShell read it;
    elsewhere as ``_tilde`` shows it, the ~ left unquoted so the shell still expands it."""
    if os.name == "nt":
        return subprocess.list2cmdline([path])
    shown = _tilde(path)
    home = "~" + os.sep
    if shown.startswith(home):
        return home + shlex.quote(shown.removeprefix(home))
    return shlex.quote(shown)


def _work_state(
    work: works.Work, current: str | None, replaced: Mapping[str, str | None]
) -> tuple[str, list[int]]:
    """A stored work's timestamp state, from its .cove file, offline. ``current`` and
    ``replaced``: your current key and your keys' replaced times, as ``_too_late`` takes
    them (``current`` None if there are no keys)."""
    coves = sorted(work.folder.glob("*.cove"))
    if not coves:
        return "no .cove file", []
    try:
        data = coves[0].read_bytes()
        blocks = works.claimed_blocks(data)
    except (OSError, InvalidCoveError, TimestampError):
        return "damaged: `sci-cove status` says why", []
    if current is not None and _too_late(parse_cove(data), work.signed, current, replaced):
        return "signed with a replaced key, too late to count: sign it again", blocks or []
    if blocks is None:
        return "not timestamped yet: don't share yet", []
    if not blocks:
        return "pending: ready to share, not to publish", []
    return "finalized: ready to publish", blocks


@app.command("verify")
def verify_command(
    paths: Annotated[
        list[Path],
        typer.Argument(
            exists=True, metavar="PATH", help="Works, .cove files or folders.", show_default=False
        ),
    ],
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="Show each check and its evidence.")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print the results as JSON.")] = False,
) -> None:
    """Check who signed a work, and when.

    Give a work to check the .cove files next to it, a .cove file to check it
    against its work, or a folder to check every .cove file in it (not in
    subfolders). Nothing is changed on disk.

    Exit code 0: all valid; 1: something is invalid; 2: wrong usage or an error (e.g.
    no .cove files found); 3: no verdict (pending, uncertain, or couldn't check).
    """
    # Exit code 1 must only ever mean "invalid", so nothing else may exit with it.
    try:
        checked, problems = _verify_all(paths)
    except (ScienceCoveError, OSError) as e:
        typer.echo(f"Error: {_safe(e)}", err=True)
        raise typer.Exit(2) from None
    except KeyboardInterrupt:  # Ctrl-C: the usual 130, not Typer's 1
        raise typer.Exit(130) from None
    except Exception:  # a bug: show it, for a report
        typer.echo("\n".join(map(_safe, traceback.format_exc().splitlines())), err=True)
        raise typer.Exit(2) from None

    if as_json:  # ensure_ascii: names and paths can't reach the terminal unescaped
        typer.echo(json.dumps(_as_json(checked, problems), indent=2, ensure_ascii=True))
    else:
        for one in checked:
            _print_report(one, verbose)
        if len(checked) > 1:
            counts = Counter(one.report.result for one in checked)
            typer.echo(", ".join(f"{n} {result}" for result, n in counts.items()) + ".")

    if any(one.report.newer for one in checked):  # stderr, so --json output stays clean
        typer.echo(
            f"Some .cove files are a newer version than sci-cove {__version__} reads. To check "
            "them, upgrade sci-cove: uv tool upgrade sci-cove (or pipx upgrade sci-cove, or "
            "pip install -U sci-cove).",
            err=True,
        )

    results = {one.report.result for one in checked}
    if Result.INVALID in results:
        raise typer.Exit(1)
    if problems or not results:
        raise typer.Exit(2)
    if results != {Result.VALID}:
        raise typer.Exit(3)


@dataclass(frozen=True)
class _Checked:
    pair: Pair
    report: Report
    bio: Bio | None
    upgraded: bool  # the proof was pending in the file, and completed in memory


def _verify_all(paths: Sequence[Path]) -> tuple[list[_Checked], list[str]]:
    """Each pair's report, and the problems: paths that led to nothing to verify.
    Problems are printed as they're found."""
    found = find(paths)
    problems = list(found.problems)
    for problem in problems:
        typer.echo(_safe(problem), err=True)
    bios: dict[str, Bio | None] = {}  # each fetched once, however many files share it
    blocks: dict[int, Block | None] = {}
    checked: list[_Checked] = []
    for pair in found.pairs:
        try:
            with pair.cove.open("rb") as file:
                data = file.read(MAX_COVE_BYTES + 1)  # never all of a huge file
        except OSError as e:
            data, problem = None, f"Can't read {pair.cove}: {e.strerror or e}."
        else:
            problem = f"{pair.cove} is too large to be a .cove file."
        if data is None or len(data) > MAX_COVE_BYTES:
            problems.append(problem)
            typer.echo(_safe(problem), err=True)
            continue
        cove, upgraded = _upgraded(data)
        wanted = needs(cove)
        bio = None
        if wanted.orcid is not None:
            if wanted.orcid not in bios:
                bios[wanted.orcid] = _bio(wanted.orcid)
            bio = bios[wanted.orcid]
        for height in wanted.blocks:
            if height not in blocks:
                blocks[height] = _block(height)
        report = verify_cove(
            pair.work_sha256, cove, bio, {height: blocks[height] for height in wanted.blocks}
        )
        checked.append(_Checked(pair, report, bio, upgraded))
    return checked, problems


def _upgraded(cove: bytes) -> tuple[bytes, bool]:
    """``cove`` with its proof completed, if it was pending and the calendars now have
    its Bitcoin confirmation; and whether it was. Only in memory: the file isn't changed."""
    try:
        parsed = parse_cove(cove)
        if parsed.proof is None or bitcoin_blocks(parsed.proof):
            return cove, False
        proof = upgrade(parsed.proof)
        if not bitcoin_blocks(proof):
            return cove, False
        return make_cove(replace(parsed, proof=proof)), True
    except (InvalidCoveError, TimestampError):
        return cove, False  # verify reports what's wrong


def _bio(orcid: str) -> Bio | None:
    """What ``orcid``'s record says, or None if ORCID couldn't be reached (or the record
    is locked for now)."""
    try:
        name, keys = fetch_person(orcid)
    except OrcidUnreachableError:
        return None
    except InvalidOrcidError as e:  # no record, or merged or deactivated: no key is listed
        return Bio({}, problem=str(e))
    return Bio(keys, name)


def _block(height: int) -> Block | None:
    try:
        return fetch_blocks([height])[height]
    except TimestampError:  # the explorers agree on an invalid header: can't check it
        return None


_WIDTH = 15  # the result column: "COULDN'T CHECK" and a space
# Results and check outcomes share these values ("valid", "fail", "pending", ...).
_COLORS: dict[str, str] = {
    Result.VALID: "green",
    Result.INVALID: "red",
    Outcome.FAIL: "red",
    Result.PENDING: "yellow",
    Result.UNCERTAIN: "yellow",
}
_UPGRADED = (
    "The proof was completed from the calendars just now; the file still has the pending one."
)


def _color(text: str, color: str | None) -> str:
    """``text`` in bold ``color``, unless NO_COLOR is set (no-color.org). typer.echo
    removes colors itself when the output isn't a terminal, e.g. piped or in a file."""
    if color is None or os.environ.get("NO_COLOR"):
        return text
    return typer.style(text, fg=color, bold=True)


def _print_report(one: _Checked, verbose: bool) -> None:
    """Everything from outside (paths, ORCID names, text in the checks) goes through
    _safe; only our own result words and colors are printed as they are."""
    report = one.report
    result = report.result.upper()
    padding = " " * (_WIDTH - len(result))
    line = f"{_safe(one.pair.work)}  {_safe(_by(one))}"
    typer.echo(f"{_color(result, _COLORS.get(report.result))}{padding}{line}")
    if verbose:
        typer.echo(f"  {'.cove file':<{_WIDTH - 2}}{_safe(one.pair.cove)}")
        for check in report.checks:
            outcome = ""
            if check.outcome != Outcome.PASS:
                outcome = _color(f"{check.outcome.upper()}:", _COLORS.get(check.outcome)) + " "
            typer.echo(f"  {check.name:<{_WIDTH - 2}}{outcome}{_safe(check.summary)}")
            for detail in check.details:
                typer.echo(f"{'':<{_WIDTH}}{_safe(detail)}")
    elif report.result != Result.VALID:
        typer.echo(f"{'':<{_WIDTH}}{_safe(_reason(report))}")
    if one.upgraded:
        typer.echo(f"{'':<{_WIDTH}}{_UPGRADED}")


def _by(one: _Checked) -> str:
    """Who signed: "signed by" only once this file, the signature and the ORCID bio all
    check out, and the key was in use then: timestamped in time, or still active while
    the timestamp is pending. Until then the record only claims a signer, and anyone can
    claim anyone."""
    report = one.report
    if report.orcid is None:
        return f"({one.pair.cove})"
    who = signer(report.orcid, one.bio.name if one.bio else None)
    outcomes = {c.name: c.outcome for c in report.checks}
    key = report.public_key
    active = bool(one.bio and key and one.bio.keys.get(fingerprint(key), "") is None)
    confirmed = all(outcomes[n] == Outcome.PASS for n in ("file", "signature", "key")) and (
        outcomes["timestamp"] == Outcome.PASS
        or (outcomes["timestamp"] == Outcome.PENDING and active)
    )
    return f"signed by {who}" if confirmed else f"claims to be by {who}"


def _reason(report: Report) -> str:
    """The summary of the check that decided ``report``'s result."""
    order = [Outcome.FAIL, Outcome.UNKNOWN, Outcome.PENDING, Outcome.UNCERTAIN]
    return next(c.summary for o in order for c in report.checks if c.outcome == o)


_JSON_VERSION = 1  # raise if a field changes meaning or is removed; adding one is fine


def _as_json(checked: Sequence[_Checked], problems: Sequence[str]) -> dict[str, object]:
    """The results for programs: the facts as fields (null if unknown), and the checks'
    sentences as people read them. A fact is given even if its check failed."""
    results: list[dict[str, object]] = []
    for one in checked:
        report, record, key, block = (
            one.report,
            one.report.record,
            one.report.public_key,
            one.report.block,
        )
        results.append(
            {
                "work": str(one.pair.work),
                "cove": str(one.pair.cove),
                "result": report.result.value,
                "orcid": report.orcid,
                "name": one.bio.name if one.bio else None,
                "content_sha256": record.content_sha256 if record else None,
                "in_reply_to_sha256": record.in_reply_to_sha256 if record else None,
                # What the signer says (e.g. DOIs), unchecked; unknown hints included.
                "hints": dict(record.hints) if record else None,
                "key_fingerprint": fingerprint(key) if key else None,
                "key_type": key.split()[0] if key else None,
                # A block's time: accurate to about 2 hours, not the moment of signing.
                "bitcoin_block_time": f"{block.time:%Y-%m-%dT%H:%M:%SZ}" if block else None,
                "bitcoin_block": block.height if block else None,
                "proof_upgraded": one.upgraded,
                "checks": [
                    {
                        "name": check.name,
                        "outcome": check.outcome.value,
                        "summary": check.summary,
                        "details": list(check.details),
                    }
                    for check in report.checks
                ],
            }
        )
    return {"version": _JSON_VERSION, "results": results, "problems": list(problems)}


_BIDI = {*range(0x202A, 0x202F), *range(0x2066, 0x206A)}  # can reorder text on screen


def _safe(text: object) -> str:
    """``text`` with control characters written as escapes (e.g. ``\\x1b``, ``\\n``), so
    text from outside, such as file names and ORCID records, can't move the cursor,
    recolor, or add fake lines in the terminal (CWE-150; cf. GnuPG's CVE-2018-12020)."""
    return "".join(
        c.encode("unicode_escape").decode()
        if unicodedata.category(c) == "Cc" or ord(c) in _BIDI
        else c
        for c in str(text)
    )


def _heading(title: str) -> None:
    typer.echo(f"\n{title}\n{'-' * len(title)}")  # plain ASCII: works in any terminal


def main() -> None:
    # Output redirected on Windows (a script, a CI log) is in the system's code page, where
    # e.g. a Chinese file name can't be written: escape it, as Python does on stderr,
    # rather than crash after signing and exit 1, "not signed".
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")  # pyright: ignore[reportUnknownMemberType]
    try:
        app()
    except ScienceCoveError as e:
        typer.echo(f"Error: {_safe(e)}", err=True)
        raise SystemExit(1) from None
    except OSError as e:  # e.g. a program that isn't there, a full disk, permission denied
        where = f"{e.filename}: " if e.filename is not None else ""  # as cat and cp say it
        typer.echo(f"Error: {_safe(where)}{_safe(e.strerror or e)}", err=True)
        raise SystemExit(1) from None
