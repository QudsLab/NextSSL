"""CommonSSL Python package (early development test release, no cryptographic functions yet)."""

__version__ = "0.0.0.dev1"
__all__ = ["__version__", "status"]


def status() -> str:
    """Return the development status of this release."""
    return "planning: no cryptographic functions yet"
