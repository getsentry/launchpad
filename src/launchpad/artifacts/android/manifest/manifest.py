"""Android manifest models and utilities."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from launchpad.utils.logging import get_logger

logger = get_logger(__name__)

# API level used by Android for unreleased preview codenames (Build.VERSION_CODES.CUR_DEVELOPMENT)
CUR_DEVELOPMENT_SDK_VERSION = 10000

# Android allows minSdkVersion to be a platform codename instead of an API level
SDK_CODENAMES: dict[str, int] = {
    "Base": 1,
    "Base11": 2,
    "Cupcake": 3,
    "Donut": 4,
    "Eclair": 5,
    "Eclair01": 6,
    "EclairMr1": 7,
    "Froyo": 8,
    "Gingerbread": 9,
    "GingerbreadMr1": 10,
    "Honeycomb": 11,
    "HoneycombMr1": 12,
    "HoneycombMr2": 13,
    "IceCreamSandwich": 14,
    "IceCreamSandwichMr1": 15,
    "JellyBean": 16,
    "JellyBeanMr1": 17,
    "JellyBeanMr2": 18,
    "Kitkat": 19,
    "KitkatWatch": 20,
    "Lollipop": 21,
    "LollipopMr1": 22,
    "M": 23,
    "N": 24,
    "NMr1": 25,
    "O": 26,
    "OMr1": 27,
    "P": 28,
    "Q": 29,
    "R": 30,
    "S": 31,
    "Sv2": 32,
    "Tiramisu": 33,
    "UpsideDownCake": 34,
    "VanillaIceCream": 35,
    "Baklava": 36,
}


def parse_min_sdk_version(value: str | None) -> int:
    """Parse a minSdkVersion value, which may be an API level or a platform codename."""
    # Default to 1 since Android assumes 1 if not specified
    if value is None or not value.strip():
        return 1

    value = value.strip()
    try:
        return int(value)
    except ValueError:
        pass

    codename_lookup = {name.lower(): level for name, level in SDK_CODENAMES.items()}
    level = codename_lookup.get(value.lower())
    if level is not None:
        return level

    logger.warning(f"Unknown minSdkVersion codename {value!r}, treating as preview SDK")
    return CUR_DEVELOPMENT_SDK_VERSION


class AndroidApplication(BaseModel):
    """Android application information from manifest."""

    model_config = ConfigDict(frozen=True)

    icon_path: str | None = Field(None, description="Path to application icon")
    label: str | None = Field(None, description="Application label")
    uses_cleartext_traffic: bool | None = Field(None, description="Whether the app uses cleartext traffic")
    reaper_instrumented: bool | None = Field(None, description="Whether the app is reaper instrumented")


class AndroidManifest(BaseModel):
    """Android manifest information."""

    model_config = ConfigDict(frozen=True)

    package_name: str = Field(..., description="Android package name")
    version_name: str | None = Field(None, description="App version name")
    version_code: str | None = Field(None, description="App version code")
    min_sdk_version: int = Field(..., description="Minimum SDK version")
    permissions: list[str] = Field(default_factory=list, description="List of app permissions")
    application: AndroidApplication | None = Field(..., description="Application information")
    is_feature_split: bool = Field(default=False, description="Whether this is a feature split")
    split: str | None = Field(None, description="Split name")
    module: Any | None = Field(None, description="Module information")


class DeliveryType(str, Enum):
    INSTALL_TIME = "install-time"
    ON_DEMAND = "on-demand"
    FAST_FOLLOW = "fast-follow"
