"""sshlens — explain what ssh will actually do for a host."""

from .core import (
    Config, Effective, Entry, Finding, Forward, JumpHop, lint,
    parse_config, parse_config_text, parse_proxy_jump, resolve,
)

__version__ = "1.0.0"

__all__ = [
    "Config", "Effective", "Entry", "Finding", "Forward", "JumpHop",
    "lint", "parse_config", "parse_config_text", "parse_proxy_jump",
    "resolve", "__version__",
]
