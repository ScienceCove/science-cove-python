"""The ``sci-cove`` command line. The only module allowed to print or exit."""

from typing import Annotated

import typer

from science_cove import __version__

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


def main() -> None:
    app()
