"""Treemap models for hierarchical size analysis."""

from __future__ import annotations

from enum import Enum
from typing import Dict, List

from pydantic import BaseModel, ConfigDict, Field


class TreemapType(str, Enum):
    """Types of elements in the treemap for visualization."""

    # Generic file categories (cross-platform)
    FILES = "files"
    EXECUTABLES = "executables"
    RESOURCES = "resources"
    ASSETS = "assets"
    MANIFESTS = "manifests"
    SIGNATURES = "signatures"
    FONTS = "fonts"
    LOCALIZATIONS = "localizations"
    AUDIO = "audio"

    # Apple-specific categories
    FRAMEWORKS = "frameworks"
    PLISTS = "plists"
    EXTENSIONS = "extensions"  # App extensions and plugins

    # Android-specific categories
    DEX = "dex"
    NATIVE_LIBRARIES = "native_libraries"
    COMPILED_RESOURCES = "compiled_resources"

    # Binary analysis categories (cross-platform)
    MODULES = "modules"
    CLASSES = "classes"
    METHODS = "methods"
    STRINGS = "strings"
    SYMBOLS = "symbols"

    # Apple binary categories
    DYLD = "dyld"
    MACHO = "macho"
    FUNCTION_STARTS = "function_starts"
    CODE_SIGNATURE = "code_signature"
    EXTERNAL_METHODS = "external_methods"

    # Binary section categories
    BINARY = "binary"

    # Container image categories
    LAYERS = "layers"
    WASTED = "wasted"  # Shipped in a layer but deleted/overwritten by a later one

    # Generic categories
    OTHER = "other"
    UNMAPPED = "unmapped"


class TreemapElementMisc(BaseModel):
    """Miscellaneous metadata for treemap elements."""

    model_config = ConfigDict(frozen=True)

    scale: int | None = Field(None, description="Scale factor for asset catalog images (1, 2, 3)")


# Mapping from file types to TreemapType
FILE_TYPE_TO_TREEMAP_TYPE: dict[str, TreemapType] = {
    # Binary types
    "macho": TreemapType.EXECUTABLES,
    "executable": TreemapType.EXECUTABLES,
    "dex": TreemapType.DEX,
    "so": TreemapType.NATIVE_LIBRARIES,
    # Asset types
    "png": TreemapType.ASSETS,
    "jpg": TreemapType.ASSETS,
    "jpeg": TreemapType.ASSETS,
    "gif": TreemapType.ASSETS,
    "pdf": TreemapType.ASSETS,
    "car": TreemapType.ASSETS,
    "mp4": TreemapType.ASSETS,
    "mov": TreemapType.ASSETS,
    "avi": TreemapType.ASSETS,
    "wmv": TreemapType.ASSETS,
    "flv": TreemapType.ASSETS,
    "mkv": TreemapType.ASSETS,
    "webm": TreemapType.ASSETS,
    "webp": TreemapType.ASSETS,
    "svg": TreemapType.ASSETS,
    "ico": TreemapType.ASSETS,
    "bmp": TreemapType.ASSETS,
    "tiff": TreemapType.ASSETS,
    "tif": TreemapType.ASSETS,
    "heic": TreemapType.ASSETS,
    "heif": TreemapType.ASSETS,
    # Resource types
    "nib": TreemapType.RESOURCES,
    "storyboard": TreemapType.RESOURCES,
    "strings": TreemapType.LOCALIZATIONS,  # iOS localization files
    "stringsdict": TreemapType.LOCALIZATIONS,  # iOS pluralization files
    "lproj": TreemapType.LOCALIZATIONS,  # iOS localization directories
    "arsc": TreemapType.RESOURCES,  # Android compiled resources
    "xml": TreemapType.RESOURCES,
    # Font types
    "ttf": TreemapType.FONTS,
    "otf": TreemapType.FONTS,
    # Other types
    "plist": TreemapType.PLISTS,
    "framework": TreemapType.FRAMEWORKS,
    "appex": TreemapType.EXTENSIONS,
    # Audio
    "mp3": TreemapType.AUDIO,
    "wav": TreemapType.AUDIO,
    "flac": TreemapType.AUDIO,
    "aac": TreemapType.AUDIO,
    "m4a": TreemapType.AUDIO,
    "aiff": TreemapType.AUDIO,
    "alac": TreemapType.AUDIO,
    "ogg": TreemapType.AUDIO,
}


class FlaggedInsight(BaseModel):
    """An insight flagged on a treemap node with its per-file savings."""

    model_config = ConfigDict(frozen=True)

    key: str = Field(..., description="Insight key (e.g. 'image_optimization')")
    savings: int = Field(..., ge=0, description="Potential savings in bytes for this file")


class TreemapElement(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str = Field(..., description="Display name of the element")
    size: int = Field(..., ge=0, description="Install size in bytes")
    type: TreemapType | None = Field(None, description="Type of element for visualization")
    path: str | None = Field(None, description="Relative file or directory path")
    is_dir: bool = Field(False, description="Whether this element represents a directory")
    """ Some files (like zip files) are not directories but have children. """
    children: List[TreemapElement] = Field(default_factory=list, description="Child elements")
    misc: TreemapElementMisc | None = Field(None, description="Optional miscellaneous data for this element")
    flagged_insights: List[FlaggedInsight] = Field(
        default_factory=list, description="Flagged insights with per-file savings"
    )


class TreemapResults(BaseModel):
    """Complete treemap analysis results."""

    model_config = ConfigDict(frozen=True)

    root: TreemapElement = Field(..., description="Root element of the treemap")
    file_count: int = Field(..., ge=0, description="Total number of files analyzed")
    category_breakdown: Dict[str, Dict[str, int]] = Field(
        default_factory=dict, description="Size breakdown by category"
    )
    platform: str = Field(default="unknown", description="Platform (ios, android, etc.)")
