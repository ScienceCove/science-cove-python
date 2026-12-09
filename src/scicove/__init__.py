"""Verifiable authorship and timestamping for research artifacts."""

from importlib.metadata import version

from scicove.errors import ScienceCoveError

__version__ = version("sci-cove")

__all__ = ["ScienceCoveError", "__version__"]
