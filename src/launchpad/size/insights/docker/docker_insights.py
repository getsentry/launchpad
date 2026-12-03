"""Container-image-specific size insights."""

from __future__ import annotations

import re

from collections import defaultdict
from dataclasses import dataclass

from launchpad.size.models.docker import (
    DevelopmentFilesInsightResult,
    DocumentationInsightResult,
    PackageCachesInsightResult,
    ShadowedFile,
    ShadowedFilesGroup,
    ShadowedFilesInsightResult,
    UnstrippedBinariesInsightResult,
    UnstrippedBinary,
)
from launchpad.size.models.insights import FileSavingsResult, FilesInsightResult
from launchpad.size.utils.image_filesystem import FileRecord, ImageFilesystem


@dataclass
class DockerInsightsInput:
    filesystem: ImageFilesystem
    layer_labels: list[str]


class ShadowedFilesInsight:
    """Bytes shipped in a layer and then deleted or overwritten in a later one.

    `RUN rm` in a separate instruction doesn't shrink an image: the file still ships in the lower layer.
    """

    def generate(self, input: DockerInsightsInput) -> ShadowedFilesInsightResult | None:
        by_pair: dict[tuple[int, int], list[FileRecord]] = defaultdict(list)
        for record in input.filesystem.all_files():
            if record.hidden_by is not None and record.size > 0:
                by_pair[(record.layer, record.hidden_by)].append(record)

        groups = []
        for (layer, hidden_by), records in by_pair.items():
            records.sort(key=lambda r: (-r.size, r.path))
            files = [
                ShadowedFile(
                    file_path=r.path,
                    total_savings=r.size,
                    layer=r.layer,
                    hidden_by_layer=hidden_by,
                    reason=r.hide_reason or "overwritten",
                )
                for r in records
            ]
            groups.append(
                ShadowedFilesGroup(
                    name=f"{input.layer_labels[layer]}  →  hidden by {input.layer_labels[hidden_by]}",
                    files=files,
                    total_savings=sum(f.total_savings for f in files),
                )
            )

        if not groups:
            return None
        groups.sort(key=lambda g: (-g.total_savings, g.name))
        return ShadowedFilesInsightResult(groups=groups, total_savings=sum(g.total_savings for g in groups))


class UnstrippedBinariesInsight:
    """ELF executables and shared libraries still carrying DWARF debug info or a symbol table."""

    MIN_SAVINGS_BYTES = 16 * 1024

    def generate(self, input: DockerInsightsInput) -> UnstrippedBinariesInsightResult | None:
        files = []
        for record in input.filesystem.visible_files():
            savings = record.elf_debug_size + record.elf_symtab_size
            if record.is_elf and savings >= self.MIN_SAVINGS_BYTES:
                files.append(
                    UnstrippedBinary(
                        file_path=record.path,
                        total_savings=savings,
                        debug_sections_savings=record.elf_debug_size,
                        symbol_table_savings=record.elf_symtab_size,
                    )
                )
        if not files:
            return None
        files.sort(key=lambda f: (-f.total_savings, f.file_path))
        return UnstrippedBinariesInsightResult(files=files, total_savings=sum(f.total_savings for f in files))


class _PathPatternInsight:
    """Flags visible files whose path matches any of PATTERNS; the whole file counts as savings."""

    PATTERNS: tuple[str, ...] = ()
    RESULT: type[FilesInsightResult] = FilesInsightResult

    def __init__(self) -> None:
        self._regex = re.compile("|".join(f"(?:{p})" for p in self.PATTERNS))

    def generate(self, input: DockerInsightsInput) -> FilesInsightResult | None:
        files = [
            FileSavingsResult(file_path=r.path, total_savings=r.size)
            for r in input.filesystem.visible_files()
            if r.size > 0 and self._regex.search(r.path)
        ]
        if not files:
            return None
        files.sort(key=lambda f: (-f.total_savings, f.file_path))
        return self.RESULT(files=files, total_savings=sum(f.total_savings for f in files))


class PackageCachesInsight(_PathPatternInsight):
    PATTERNS = (
        r"^var/lib/apt/lists/",
        r"^var/cache/(apt|apk|yum|dnf|zypp)/",
        r"^var/log/(apt|dpkg\.log|alternatives\.log)",
        r"(^|/)\.cache/(pip|uv|pypoetry|go-build|yarn|node-gyp)/",
        r"(^|/)\.npm/_cacache/",
        r"(^|/)\.yarn/cache/",
        r"^usr/local/share/\.cache/",
        r"(^|/)\.gradle/caches/",
        r"^tmp/",
        r"^var/tmp/",
    )
    RESULT = PackageCachesInsightResult


class DevelopmentFilesInsight(_PathPatternInsight):
    """Usually a sign of a missing multi-stage build: compile-time files in the runtime image."""

    PATTERNS = (
        r"^usr/(local/)?include/",
        r"^usr/(local/)?lib(64)?/(.*/)?[^/]+\.(a|la|o)$",
        r"^usr/(local/)?lib(64)?/(.*/)?pkgconfig/",
        r"^usr/(local/)?lib(64)?/gcc/",
        r"^usr/libexec/gcc/",
        r"(^|/)site-packages/[^/]+/(tests?|testing)/",
    )
    RESULT = DevelopmentFilesInsightResult


class DocumentationInsight(_PathPatternInsight):
    PATTERNS = (
        r"^usr/(local/)?share/(doc|man|info|gtk-doc|help)/",
        r"^usr/share/locale/",
    )
    RESULT = DocumentationInsightResult
