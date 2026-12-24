"""Models for container image size analysis."""

from __future__ import annotations

from typing import List, Literal

from pydantic import BaseModel, ConfigDict, Field

from .common import BaseAnalysisResults, BaseAppInfo
from .insights import (
    DuplicateFilesInsightResult,
    FileSavingsResult,
    FileSavingsResultGroup,
    FilesInsightResult,
    GroupsInsightResult,
)

DOCKER_ANALYSIS_VERSION = "0.1.0"


class DockerImageInfo(BaseAppInfo):
    """Image identity. `name`/`app_id` hold the repository, `version` the tag, `build` the short config digest."""

    model_config = ConfigDict(frozen=True)

    repo_tags: List[str] = Field(default_factory=list, description="Tags the image was exported with")
    config_digest: str = Field(..., description="Digest of the image config (the image ID)")
    architecture: str | None = Field(None, description="CPU architecture")
    os: str | None = Field(None, description="Operating system")
    created: str | None = Field(None, description="Image creation timestamp")


class DockerLayer(BaseModel):
    model_config = ConfigDict(frozen=True)

    index: int = Field(..., ge=0)
    digest: str = Field(..., description="Uncompressed layer digest (diff ID)")
    created_by: str | None = Field(None, description="Instruction that created this layer")
    size: int = Field(..., ge=0, description="Bytes of file content the layer adds")
    download_size: int = Field(..., ge=0, description="Compressed size (actual or estimated gzip)")
    download_size_estimated: bool = Field(..., description="True when download_size is a gzip estimate")
    file_count: int = Field(..., ge=0)
    wasted_size: int = Field(..., ge=0, description="Bytes deleted or overwritten by later layers")


class ShadowedFile(FileSavingsResult):
    """A file shipped in a layer but not visible in the final image."""

    layer: int = Field(..., description="Layer that ships the file")
    hidden_by_layer: int = Field(..., description="Layer that deleted or overwrote it")
    reason: Literal["deleted", "overwritten", "metadata_only"] = Field(
        ..., description="metadata_only: rewritten with identical content (e.g. chown/chmod in a later RUN)"
    )


class ShadowedFilesGroup(FileSavingsResultGroup):
    files: List[ShadowedFile] = Field(...)  # type: ignore[assignment]


class ShadowedFilesInsightResult(GroupsInsightResult):
    """Files present in a lower layer but deleted or overwritten by a later one, grouped by layer pair."""

    groups: List[ShadowedFilesGroup] = Field(...)  # type: ignore[assignment]


class UnstrippedBinary(FileSavingsResult):
    debug_sections_savings: int = Field(..., ge=0)
    symbol_table_savings: int = Field(..., ge=0)


class UnstrippedBinariesInsightResult(FilesInsightResult):
    files: List[UnstrippedBinary] = Field(...)  # type: ignore[assignment]


class PackageCachesInsightResult(FilesInsightResult):
    """Package manager caches and temp files left in the image."""


class DevelopmentFilesInsightResult(FilesInsightResult):
    """Headers, static libraries and other build-time-only files."""


class DocumentationInsightResult(FilesInsightResult):
    """Man pages, info pages and package docs."""


class DockerInsightResults(BaseModel):
    model_config = ConfigDict(frozen=True)

    shadowed_files: ShadowedFilesInsightResult | None = Field(None)
    duplicate_files: DuplicateFilesInsightResult | None = Field(None)
    unstripped_binaries: UnstrippedBinariesInsightResult | None = Field(None)
    package_caches: PackageCachesInsightResult | None = Field(None)
    development_files: DevelopmentFilesInsightResult | None = Field(None)
    documentation: DocumentationInsightResult | None = Field(None)


class DockerAnalysisResults(BaseAnalysisResults):
    model_config = ConfigDict(frozen=True)

    app_info: DockerImageInfo = Field(...)
    layers: List[DockerLayer] = Field(default_factory=list)
    insights: DockerInsightResults | None = Field(None)
