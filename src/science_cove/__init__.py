"""Verifiable authorship and timestamping for research artifacts.
"""

from importlib.metadata import version

from science_cove.errors import ScienceCoveError

__version__ = version("science-cove")

__all__ = ["ScienceCoveError", "__version__"]
