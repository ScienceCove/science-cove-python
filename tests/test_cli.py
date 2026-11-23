import shutil
import subprocess
import sys
from pathlib import Path

from typer.testing import CliRunner

from science_cove import __version__
from science_cove.cli import app


def test_version() -> None:
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output == f"sci-cove {__version__}\n"


def test_python_dash_m() -> None:
    out = subprocess.run(
        [sys.executable, "-m", "science_cove", "--version"],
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


def test_library_does_not_import_cli() -> None:
    """``import science_cove`` must not pull in Typer or anything else CLI-only."""
    code = "import sys, science_cove; print('typer' in sys.modules)"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "False"
