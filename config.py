"""
Filename    : config.py
Project     : Discord Link Blocker
Description : Reading and validating config.toml.
"""

from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    import tomli as tomllib

CONFIG_PATH = Path(__file__).with_name("config.toml")

class ConfigError(Exception):
    """config.toml is missing, unreadable, or contains an invalid value."""

@dataclass(frozen=True)
class Config:
    # Content of config.toml

    whitelist_roles: tuple
    suspicious_image_counts: frozenset
    block_role_mentions: bool
    duplicate_window_seconds: int
    malicious_threshold: int
    blacklisted_domains: tuple

def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)

def _get(data: dict, key: str, is_valid, expected: str):
    if key not in data:
        raise ConfigError(f"the key '{key}' is missing")
    if not is_valid(data[key]):
        raise ConfigError(f"'{key}' must be {expected}")
    return data[key]

def load_config(path: Path = CONFIG_PATH) -> Config:
    # Load the configuration.
    # raises ConfigError: with a readable message if the file is missing or invalid
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise ConfigError(f"file not found : {path}") from error
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise ConfigError(f"invalid syntax : {error}") from error

    def is_list_of(check):
        return lambda value: isinstance(value, list) and all(check(item) for item in value)

    def is_text(value):
        return isinstance(value, str) and value.strip() != ""

    def is_positive(value):
        return _is_int(value) and value >= 1

    return Config(
        whitelist_roles=tuple(
            str(role)
            for role in _get(
                data,
                "whitelist_roles",
                is_list_of(lambda role: is_text(role) or _is_int(role)),
                "a list of role names or IDs",
            )
        ),
        suspicious_image_counts=frozenset(
            _get(
                data,
                "suspicious_image_counts",
                is_list_of(is_positive),
                "a list of positive integers",
            )
        ),
        block_role_mentions=_get(
            data, "block_role_mentions", lambda value: isinstance(value, bool), "true or false"
        ),
        duplicate_window_seconds=_get(
            data, "duplicate_window_seconds", is_positive, "a number of seconds"
        ),
        malicious_threshold=_get(
            data, "malicious_threshold", is_positive, "a number greater than or equal to 1"
        ),
        blacklisted_domains=tuple(
            _get(data, "blacklisted_domains", is_list_of(is_text), "a list of domains")
        ),
    )