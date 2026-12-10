"""The ``sci-cove`` command line. The only module allowed to print or exit."""

import json
import os
import shutil
import traceback
import unicodedata
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from scicove import __version__, config, sshsig
from scicove.cove import Cove, InvalidCoveError, make_cove, parse_cove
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
from scicove.signing import KEY_NAMESPACE, sign, signature_public_key, verify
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
    typer.echo(gen_bio_key_text(keys))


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

    Exit code 0: all valid; 1: something is invalid; 2: anything else
    (pending, uncertain, couldn't check, or nothing to check).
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

    results = {one.report.result for one in checked}
    if Result.INVALID in results:
        raise typer.Exit(1)
    if problems or results != {Result.VALID}:
        raise typer.Exit(2)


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
    try:
        app()
    except ScienceCoveError as e:
        typer.echo(f"Error: {_safe(e)}", err=True)
        raise SystemExit(1) from None
