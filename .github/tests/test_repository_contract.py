"""Repository metadata and translation contracts used by HACS and the shared CI engine."""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path
from typing import Any

from custom_components.yubikey_totp_mfa import (
    _build_totp_config,
    _service_response_mode,
)
from custom_components.yubikey_totp_mfa.const import DOMAIN

ROOT = Path(__file__).resolve().parents[2]
COMPONENT = ROOT / "custom_components" / DOMAIN


def _key_paths(value: dict[str, Any], prefix: str = "") -> set[str]:
    paths: set[str] = set()
    for key, child in value.items():
        path = f"{prefix}{key}"
        paths.add(path)
        if isinstance(child, dict):
            paths.update(_key_paths(child, f"{path}."))
    return paths


def _png_size(path: Path) -> tuple[int, int]:
    content = path.read_bytes()
    assert content[:8] == b"\x89PNG\r\n\x1a\n"
    return struct.unpack(">II", content[16:24])


def test_repository_contains_only_the_yubikey_integration() -> None:
    manifests = list((ROOT / "custom_components").glob("*/manifest.json"))
    assert [manifest.parent.name for manifest in manifests] == [DOMAIN]


def test_manifest_and_hacs_metadata_match_the_published_integration() -> None:
    manifest = json.loads((COMPONENT / "manifest.json").read_text(encoding="utf-8"))
    hacs = json.loads((ROOT / "hacs.json").read_text(encoding="utf-8"))

    assert manifest["domain"] == DOMAIN
    assert manifest["categories"] == ["security_safety"]
    assert hacs["zip_release"] is True
    assert hacs["filename"] == f"{DOMAIN}.zip"
    # Compatibility CI tests the declared minimum and may update it automatically.
    # Require a canonical stable version here, not a second hard-coded minimum.
    minimum = hacs["homeassistant"]
    assert isinstance(minimum, str)
    assert re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", minimum)
    compatibility = json.loads((ROOT / ".github" / "ha-compatibility.json").read_text())
    assert compatibility["five_year"] is True


def test_translation_keys_are_complete_and_english_matches_strings() -> None:
    english = json.loads(
        (COMPONENT / "translations" / "en.json").read_text(encoding="utf-8")
    )
    strings = json.loads((COMPONENT / "strings.json").read_text(encoding="utf-8"))
    german = json.loads(
        (COMPONENT / "translations" / "de.json").read_text(encoding="utf-8")
    )

    assert english == strings
    assert _key_paths(english) == _key_paths(german)
    assert "mfa_setup.yubikey_totp_mfa.step.init" in _key_paths(english)


def test_brand_images_use_home_assistant_sizes() -> None:
    brand = COMPONENT / "brand"
    assert _png_size(brand / "icon.png") == (256, 256)
    assert _png_size(brand / "logo.png") == (512, 256)


def test_entry_defaults_are_exercisable_without_importing_home_assistant() -> None:
    config = _build_totp_config({})
    assert config.issuer == "Home Assistant"
    assert config.digits == 6
    assert config.period == 30
    assert config.algorithm == "SHA1"

    configured = _build_totp_config({"digits": "8", "algorithm": "SHA512"})
    assert configured.digits == 8
    assert configured.algorithm == "SHA512"


def test_service_response_mode_is_optional_on_older_core() -> None:
    class SupportsResponse:
        ONLY = object()

    assert _service_response_mode(object()) is None
    assert _service_response_mode(
        type("Core", (), {"SupportsResponse": SupportsResponse})
    ) is (SupportsResponse.ONLY)
