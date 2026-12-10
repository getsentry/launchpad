"""Size analysis for container images."""

from __future__ import annotations

import hashlib
import logging
import os
import posixpath
import re
import tarfile

from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any, TypeVar

from launchpad.artifacts.docker.docker_image import DockerImage, DockerImageError, LayerRef, gzip_stream_size
from launchpad.parsers.elf.elf_sections import is_elf, parse_elf_sections
from launchpad.size.insights.common.duplicate_files import DuplicateFilesInsight
from launchpad.size.insights.docker.docker_insights import (
    DevelopmentFilesInsight,
    DockerInsightsInput,
    DocumentationInsight,
    PackageCachesInsight,
    ShadowedFilesInsight,
    UnstrippedBinariesInsight,
)
from launchpad.size.insights.insight import InsightsInput
from launchpad.size.models.common import FileAnalysis, FileInfo
from launchpad.size.models.docker import (
    DOCKER_ANALYSIS_VERSION,
    DockerAnalysisResults,
    DockerImageInfo,
    DockerInsightResults,
    DockerLayer,
)
from launchpad.size.models.insights import DuplicateFilesInsightResult
from launchpad.size.models.treemap import (
    FILE_TYPE_TO_TREEMAP_TYPE,
    FlaggedInsight,
    TreemapElement,
    TreemapResults,
    TreemapType,
)
from launchpad.size.utils.image_filesystem import (
    WHITEOUT_PREFIX,
    FileRecord,
    ImageFilesystem,
    normalize_layer_path,
)
from launchpad.size.utils.insight_path_map import build_insight_path_map

logger = logging.getLogger(__name__)

T = TypeVar("T")

_READ_CHUNK = 1 << 20
# Classic builder: "/bin/sh -c #(nop)  CMD [...]" or "/bin/sh -c apt-get ...".
# BuildKit: "RUN |2 ARG1=a ARG2=b /bin/sh -c apt-get ..." (build args prefixed with their count).
_NOP_PREFIX = re.compile(r"^/bin/sh -c #\(nop\)\s*")
_SHELL_PREFIX = re.compile(r"^(RUN )?(\|\d+ (\S+=\S* )*)?/bin/sh -c ")
_BUILDKIT_SUFFIX = re.compile(r"\s*# buildkit$")


class DockerAnalyzer:
    MAX_ENTRIES = 2_000_000
    MAX_ELF_PARSE_BYTES = 512 * 1024 * 1024
    MIN_DUPLICATE_SAVINGS = 4 * 1024

    def __init__(
        self,
        skip_treemap: bool = False,
        skip_download_size: bool = False,
        download_size_workers: int | None = None,
        **_ignored: Any,
    ) -> None:
        self.skip_treemap = skip_treemap
        self.skip_download_size = skip_download_size
        self.download_size_workers = download_size_workers or min(8, os.cpu_count() or 2)

    def analyze(self, image: DockerImage) -> DockerAnalysisResults:
        meta = image.metadata
        layers = meta.layers
        labels = [_layer_label(layer) for layer in layers]

        with ThreadPoolExecutor(max_workers=self.download_size_workers) as pool:
            download_futures = self._start_download_size_estimates(pool, image, layers)
            filesystem, layer_stats = self._read_layers(image, layers)
            download_sizes = [
                f.result() if f is not None else layer.blob_size for f, layer in zip(download_futures, layers)
            ]

        insights = self._generate_insights(filesystem, labels)

        docker_layers = []
        for layer, (size, file_count), download_size in zip(layers, layer_stats, download_sizes):
            wasted = sum(r.size for r in filesystem.layers[layer.index] if not r.visible)
            docker_layers.append(
                DockerLayer(
                    index=layer.index,
                    digest=layer.digest,
                    created_by=_clean_command(layer.created_by),
                    size=size,
                    download_size=download_size,
                    download_size_estimated=layer.compression == "none" and not self.skip_download_size,
                    file_count=file_count,
                    wasted_size=wasted,
                )
            )

        file_analysis = _build_file_analysis(filesystem)
        treemap = None if self.skip_treemap else _build_treemap(meta.repo_tags, filesystem, labels, insights)

        return DockerAnalysisResults(
            analysis_version=DOCKER_ANALYSIS_VERSION,
            app_info=_image_info(image),
            layers=docker_layers,
            file_analysis=file_analysis,
            treemap=treemap,
            install_size=sum(layer.size for layer in docker_layers),
            download_size=sum(layer.download_size for layer in docker_layers),
            insights=insights,
            use_si_units=True,
        )

    def _start_download_size_estimates(
        self, pool: ThreadPoolExecutor, image: DockerImage, layers: list[LayerRef]
    ) -> list[Future[int] | None]:
        futures: list[Future[int] | None] = []
        for layer in layers:
            if layer.compression != "none" or self.skip_download_size:
                futures.append(None)
                continue
            offset = image.blob_offset(layer)
            futures.append(pool.submit(_gzip_size_of_range, image.path, offset, layer.blob_size))
        return futures

    def _read_layers(self, image: DockerImage, layers: list[LayerRef]) -> tuple[ImageFilesystem, list[tuple[int, int]]]:
        filesystem = ImageFilesystem()
        stats: list[tuple[int, int]] = []
        entries = 0
        for layer in layers:
            index = filesystem.start_layer()
            layer_size = 0
            file_count = 0
            with image.open_layer(layer) as tf:
                for member in tf:
                    entries += 1
                    if entries > self.MAX_ENTRIES:
                        raise DockerImageError(f"Image has more than {self.MAX_ENTRIES} filesystem entries")
                    path = normalize_layer_path(member.name)
                    if path is None:
                        continue
                    if posixpath.basename(path).startswith(WHITEOUT_PREFIX):
                        filesystem.whiteout(path, index)
                    elif member.isdir():
                        filesystem.add_directory(path, index)
                    elif member.issym():
                        filesystem.add(FileRecord(path=path, layer=index, size=0, kind="symlink"))
                    elif member.islnk():
                        filesystem.add(FileRecord(path=path, layer=index, size=0, kind="hardlink"))
                    elif member.isreg():
                        record = self._read_regular_file(tf, member, path, index)
                        filesystem.add(record)
                        layer_size += record.size
                        file_count += 1
            stats.append((layer_size, file_count))
            logger.debug("Read layer %d: %d files, %d bytes", index, file_count, layer_size)
        return filesystem, stats

    def _read_regular_file(self, tf: tarfile.TarFile, member: tarfile.TarInfo, path: str, layer: int) -> FileRecord:
        record = FileRecord(path=path, layer=layer, size=member.size)
        f = tf.extractfile(member)
        if f is None:
            return record

        digest = hashlib.md5(usedforsecurity=False)
        first = f.read(_READ_CHUNK)
        if is_elf(first) and member.size <= self.MAX_ELF_PARSE_BYTES:
            data = first + f.read()
            digest.update(data)
            record.is_elf = True
            elf = parse_elf_sections(data)
            if elf is not None and elf.is_executable_or_shared:
                record.elf_debug_size = elf.debug_size
                record.elf_symtab_size = elf.symtab_size
        else:
            record.is_elf = is_elf(first)
            digest.update(first)
            while chunk := f.read(_READ_CHUNK):
                digest.update(chunk)
        record.hash = digest.hexdigest()
        return record

    def _generate_insights(self, filesystem: ImageFilesystem, labels: list[str]) -> DockerInsightResults:
        input = DockerInsightsInput(filesystem=filesystem, layer_labels=labels)
        return DockerInsightResults(
            shadowed_files=_run(ShadowedFilesInsight().generate, input),
            duplicate_files=_run(self._duplicate_files, filesystem),
            unstripped_binaries=_run(UnstrippedBinariesInsight().generate, input),
            package_caches=_run(PackageCachesInsight().generate, input),  # type: ignore[arg-type]
            development_files=_run(DevelopmentFilesInsight().generate, input),  # type: ignore[arg-type]
            documentation=_run(DocumentationInsight().generate, input),  # type: ignore[arg-type]
        )

    def _duplicate_files(self, filesystem: ImageFilesystem) -> DuplicateFilesInsightResult | None:
        result = DuplicateFilesInsight().generate(
            InsightsInput(
                app_info=None,  # type: ignore[arg-type]  # not used by this insight
                file_analysis=_build_file_analysis(filesystem, include_directories=True),
                binary_analysis=[],
            )
        )
        if result is None:
            return None
        groups = [g for g in result.groups if g.total_savings >= self.MIN_DUPLICATE_SAVINGS]
        if not groups:
            return None
        return DuplicateFilesInsightResult(groups=groups, total_savings=sum(g.total_savings for g in groups))


def _run(fn: Callable[[Any], T | None], arg: Any) -> T | None:
    try:
        return fn(arg)
    except Exception:
        logger.exception("Insight %s failed", getattr(fn, "__qualname__", fn))
        return None


def _gzip_size_of_range(path: Path, offset: int, length: int) -> int:
    with open(path, "rb") as f:
        f.seek(offset)
        return gzip_stream_size(f, length)


def _image_info(image: DockerImage) -> DockerImageInfo:
    meta = image.metadata
    reference = meta.repo_tags[0] if meta.repo_tags else ""
    repository, tag = _split_reference(reference)
    short_digest = meta.config_digest.split(":")[-1][:12]
    return DockerImageInfo(
        name=reference or short_digest,
        app_id=repository or short_digest,
        version=tag or "untagged",
        build=short_digest,
        repo_tags=meta.repo_tags,
        config_digest=meta.config_digest,
        architecture=meta.architecture,
        os=meta.os,
        created=meta.created,
    )


def _split_reference(reference: str) -> tuple[str, str]:
    name, _, digest = reference.partition("@")
    slash = name.rfind("/")
    colon = name.rfind(":")
    if colon > slash:
        return name[:colon], name[colon + 1 :]
    return name, digest


def _clean_command(created_by: str | None) -> str | None:
    if not created_by:
        return None
    command = _BUILDKIT_SUFFIX.sub("", created_by.strip())
    if _NOP_PREFIX.match(command):
        command = _NOP_PREFIX.sub("", command)
    elif _SHELL_PREFIX.match(command):
        command = "RUN " + _SHELL_PREFIX.sub("", command)
    return " ".join(command.split())


def _layer_label(layer: LayerRef) -> str:
    command = _clean_command(layer.created_by)
    if not command:
        return f"#{layer.index}"
    if len(command) > 60:
        command = command[:57] + "..."
    return f"#{layer.index} {command}"


def _treemap_type(record: FileRecord) -> TreemapType:
    if not record.visible:
        return TreemapType.WASTED
    name = posixpath.basename(record.path)
    if record.is_elf:
        return TreemapType.NATIVE_LIBRARIES if ".so" in name else TreemapType.EXECUTABLES
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return FILE_TYPE_TO_TREEMAP_TYPE.get(ext, TreemapType.FILES)


def _build_file_analysis(filesystem: ImageFilesystem, include_directories: bool = False) -> FileAnalysis:
    items: list[FileInfo] = []
    dir_entries: dict[str, list[tuple[str, str, int]]] = defaultdict(list)

    for record in filesystem.visible_files():
        name = posixpath.basename(record.path)
        file_hash = record.hash or f"{record.kind}:{record.path}"
        items.append(
            FileInfo(
                path=record.path,
                hash=file_hash,
                full_path=None,
                size=record.size,
                file_type=name.rsplit(".", 1)[-1].lower() if "." in name else "unknown",
                treemap_type=_treemap_type(record),
                is_dir=False,
            )
        )
        if include_directories:
            dir_entries[posixpath.dirname(record.path)].append((name, file_hash, record.size))

    if include_directories:
        items.extend(_merkle_directories(dir_entries))

    return FileAnalysis(items=items)


def _merkle_directories(dir_entries: dict[str, list[tuple[str, str, int]]]) -> list[FileInfo]:
    """Content-hash every directory from its children so identical trees (e.g. copied venvs) match."""
    all_dirs = set()
    for directory in list(dir_entries):
        while directory:
            all_dirs.add(directory)
            directory = posixpath.dirname(directory)
    # Deepest first so children are hashed before their parents.
    ordered = sorted(all_dirs, key=lambda d: d.count("/"), reverse=True)

    results: list[FileInfo] = []
    for directory in ordered:
        entries = sorted(dir_entries.get(directory, []))
        dir_hash = hashlib.md5("\n".join(f"{n}:{h}" for n, h, _ in entries).encode(), usedforsecurity=False)
        size = sum(s for _, _, s in entries)
        results.append(
            FileInfo(
                path=directory,
                hash=dir_hash.hexdigest(),
                full_path=None,
                size=0,
                file_type="directory",
                treemap_type=TreemapType.FILES,
                is_dir=True,
                size_including_children=size,
            )
        )
        dir_entries[posixpath.dirname(directory)].append(
            (posixpath.basename(directory) + "/", dir_hash.hexdigest(), size)
        )
    return results


def _build_treemap(
    repo_tags: list[str],
    filesystem: ImageFilesystem,
    labels: list[str],
    insights: DockerInsightResults,
) -> TreemapResults:
    """One top-level node per layer (i.e. per Dockerfile instruction), each holding the files it ships."""
    visible_flags = build_insight_path_map(insights.model_copy(update={"shadowed_files": None}))

    layer_nodes = []
    file_count = 0
    breakdown: dict[str, dict[str, int]] = defaultdict(lambda: {"size": 0})
    for index, records in enumerate(filesystem.layers):
        root: dict[str, Any] = {}
        for record in records:
            if record.size == 0:
                continue
            node = root
            parts = record.path.split("/")
            for part in parts[:-1]:
                child = node.setdefault(part + "/", {})
                node = child
            node[parts[-1]] = record
            file_count += 1
            breakdown[_treemap_type(record).value]["size"] += record.size

        children = _tree_to_elements(root, f"layer{index}", visible_flags)
        if not children:
            continue
        layer_nodes.append(
            TreemapElement(
                name=labels[index],
                size=sum(c.size for c in children),
                type=TreemapType.LAYERS,
                path=f"layer{index}",
                is_dir=True,
                children=children,
            )
        )

    total = sum(n.size for n in layer_nodes)
    return TreemapResults(
        root=TreemapElement(
            name=repo_tags[0] if repo_tags else "image",
            size=total,
            is_dir=True,
            children=layer_nodes,
        ),
        file_count=file_count,
        category_breakdown=dict(breakdown),
        platform="docker",
    )


def _tree_to_elements(
    tree: dict[str, Any], prefix: str, visible_flags: dict[str, list[FlaggedInsight]], dir_path: str = ""
) -> list[TreemapElement]:
    elements = []
    for key, value in tree.items():
        if isinstance(value, FileRecord):
            if value.visible:
                flagged = visible_flags.get(value.path, [])
            else:
                flagged = [FlaggedInsight(key="shadowed_files", savings=value.size)]
            elements.append(
                TreemapElement(
                    name=key,
                    size=value.size,
                    type=_treemap_type(value),
                    path=f"{prefix}/{value.path}",
                    flagged_insights=flagged,
                )
            )
            continue

        name = key.rstrip("/")
        sub_path = posixpath.join(dir_path, name)
        path = f"{prefix}/{sub_path}"
        children = _tree_to_elements(value, prefix, visible_flags, sub_path)
        # Collapse single-directory chains (usr/lib/python3.13/site-packages) into one node.
        while len(children) == 1 and children[0].is_dir:
            only = children[0]
            name = f"{name}/{only.name}"
            path = only.path or path
            children = only.children
        if not children:
            continue
        elements.append(
            TreemapElement(
                name=name,
                size=sum(c.size for c in children),
                type=_dominant_type(children),
                path=path,
                is_dir=True,
                children=children,
            )
        )
    elements.sort(key=lambda e: -e.size)
    return elements


def _dominant_type(children: list[TreemapElement]) -> TreemapType | None:
    sizes: dict[TreemapType, int] = defaultdict(int)
    for child in children:
        if child.type is not None:
            sizes[child.type] += child.size
    return max(sizes, key=lambda t: sizes[t]) if sizes else None
