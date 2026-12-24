"""Container image artifact backed by a `docker save` or OCI image-layout tarball.

The tarball is never extracted to disk: layers are read in place via ``tarfile``, so untrusted member
names are only ever used as dictionary keys and lookup strings, never as filesystem paths.
"""

from __future__ import annotations

import gzip
import json
import tarfile

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from launchpad.artifacts.artifact import Artifact

TAR_MAGIC_OFFSET = 257
TAR_MAGIC = b"ustar"

_INDEX_MEDIA_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
)
_GZIP_MAGIC = b"\x1f\x8b"
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


class DockerImageError(ValueError):
    pass


@dataclass(frozen=True)
class LayerRef:
    index: int
    member_name: str
    """Name of the layer blob inside the outer tarball."""
    digest: str
    blob_size: int
    compression: str
    """'none', 'gzip' or 'zstd' — how the blob is stored in the tarball."""
    created_by: str | None = None
    created: str | None = None


@dataclass(frozen=True)
class DockerImageMetadata:
    repo_tags: list[str]
    config_digest: str
    architecture: str | None
    os: str | None
    created: str | None
    layers: list[LayerRef] = field(default_factory=list)


def is_image_tarball(path: Path) -> bool:
    """Cheap sniff: an uncompressed tar whose root contains manifest.json or index.json."""
    with open(path, "rb") as f:
        header = f.read(512)
    if header[TAR_MAGIC_OFFSET : TAR_MAGIC_OFFSET + len(TAR_MAGIC)] != TAR_MAGIC:
        return False
    try:
        with tarfile.open(path, "r:") as tf:
            names = {_normalize(n) for n in tf.getnames()}
    except tarfile.TarError:
        return False
    return "manifest.json" in names or ("index.json" in names and "oci-layout" in names)


class DockerImage(Artifact):
    """A container image exported with `docker save` (or `skopeo copy ... oci-archive:`)."""

    MAX_LAYERS = 1000

    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self._tar = tarfile.open(path, "r:")
        self._members = {_normalize(m.name): m for m in self._tar.getmembers() if m.isfile()}
        self.metadata = self._read_metadata()

    def __del__(self) -> None:
        tar = getattr(self, "_tar", None)
        if tar is not None:
            tar.close()
        super().__del__()

    @contextmanager
    def open_layer(self, layer: LayerRef) -> Iterator[tarfile.TarFile]:
        """Open a layer as a TarFile. Members must be consumed in order (layers may be compressed)."""
        blob = self._extract(layer.member_name)
        if layer.compression == "zstd":
            raise DockerImageError("zstd-compressed layers are not supported yet; re-export with `docker save`")
        mode = "r:gz" if layer.compression == "gzip" else "r:"
        with tarfile.open(fileobj=blob, mode=mode) as tf:
            yield tf

    def blob_offset(self, layer: LayerRef) -> int:
        """Offset of a layer blob's bytes within the outer tarball, for independent readers."""
        return self._members[layer.member_name].offset_data

    def read_json(self, name: str) -> Any:
        try:
            return json.load(self._extract(name))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise DockerImageError(f"Invalid JSON in {name}") from e

    def _extract(self, name: str) -> IO[bytes]:
        member = self._members.get(_normalize(name))
        if member is None:
            raise DockerImageError(f"Missing blob in image tarball: {name}")
        f = self._tar.extractfile(member)
        assert f is not None
        return f

    def _read_metadata(self) -> DockerImageMetadata:
        if "manifest.json" in self._members:
            return self._read_docker_manifest()
        return self._read_oci_layout()

    def _read_docker_manifest(self) -> DockerImageMetadata:
        manifests = self.read_json("manifest.json")
        if not isinstance(manifests, list) or not manifests:
            raise DockerImageError("manifest.json does not describe any image")
        if len(manifests) > 1:
            raise DockerImageError("Tarball contains multiple images; export one image at a time")

        entry = manifests[0]
        config_name = _normalize(entry["Config"])
        config = self.read_json(config_name)
        layer_names = [_normalize(n) for n in entry["Layers"]]
        return self._build_metadata(
            config=config,
            config_digest=_digest_from_blob_name(config_name),
            repo_tags=list(entry.get("RepoTags") or []),
            layer_blobs=[(n, _digest_from_blob_name(n), None) for n in layer_names],
        )

    def _read_oci_layout(self) -> DockerImageMetadata:
        index = self.read_json("index.json")
        repo_tags: list[str] = []
        manifest = self._resolve_manifest(index, repo_tags, depth=0)
        if manifest is None:
            raise DockerImageError("No image manifest with all blobs present was found in index.json")

        config_desc = manifest["config"]
        config = self.read_json(_blob_name(config_desc["digest"]))
        layer_blobs = [(_blob_name(d["digest"]), d["digest"], d.get("mediaType")) for d in manifest["layers"]]
        return self._build_metadata(
            config=config,
            config_digest=config_desc["digest"],
            repo_tags=repo_tags,
            layer_blobs=layer_blobs,
        )

    def _resolve_manifest(self, index: dict[str, Any], repo_tags: list[str], depth: int) -> dict[str, Any] | None:
        if depth > 4:
            return None
        for desc in index.get("manifests", []):
            annotations = desc.get("annotations") or {}
            if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
                continue
            name = annotations.get("io.containerd.image.name")
            if name and name not in repo_tags:
                repo_tags.append(name)
            blob = _blob_name(desc["digest"])
            if blob not in self._members:
                # Multi-platform indexes list platforms that weren't exported.
                continue
            doc = self.read_json(blob)
            if desc.get("mediaType") in _INDEX_MEDIA_TYPES or "manifests" in doc:
                resolved = self._resolve_manifest(doc, repo_tags, depth + 1)
                if resolved is not None:
                    return resolved
            elif all(_blob_name(layer["digest"]) in self._members for layer in doc.get("layers", [])):
                return doc
        return None

    def _build_metadata(
        self,
        *,
        config: dict[str, Any],
        config_digest: str,
        repo_tags: list[str],
        layer_blobs: list[tuple[str, str, str | None]],
    ) -> DockerImageMetadata:
        if len(layer_blobs) > self.MAX_LAYERS:
            raise DockerImageError(f"Image has too many layers ({len(layer_blobs)})")

        history = [h for h in config.get("history", []) if not h.get("empty_layer")]
        if len(history) != len(layer_blobs):
            history = []
        diff_ids = (config.get("rootfs") or {}).get("diff_ids") or []

        layers = []
        for i, (name, digest, media_type) in enumerate(layer_blobs):
            if name not in self._members:
                raise DockerImageError(f"Missing layer blob: {name}")
            h = history[i] if history else {}
            layers.append(
                LayerRef(
                    index=i,
                    member_name=name,
                    digest=diff_ids[i] if i < len(diff_ids) else digest,
                    blob_size=self._members[name].size,
                    compression=self._detect_compression(name, media_type),
                    created_by=h.get("created_by"),
                    created=h.get("created"),
                )
            )

        return DockerImageMetadata(
            repo_tags=repo_tags,
            config_digest=config_digest,
            architecture=config.get("architecture"),
            os=config.get("os"),
            created=config.get("created"),
            layers=layers,
        )

    def _detect_compression(self, name: str, media_type: str | None) -> str:
        if media_type:
            if media_type.endswith("+zstd") or media_type.endswith(".zstd"):
                return "zstd"
            if media_type.endswith("+gzip") or media_type.endswith(".gzip"):
                return "gzip"
        head = self._extract(name).read(4)
        if head.startswith(_GZIP_MAGIC):
            return "gzip"
        if head.startswith(_ZSTD_MAGIC):
            return "zstd"
        return "none"


def _normalize(name: str) -> str:
    while name.startswith("./"):
        name = name[2:]
    return name.lstrip("/")


def _blob_name(digest: str) -> str:
    algorithm, _, hex_digest = digest.partition(":")
    return f"blobs/{algorithm}/{hex_digest}"


def _digest_from_blob_name(name: str) -> str:
    parts = name.split("/")
    if len(parts) == 3 and parts[0] == "blobs":
        return f"{parts[1]}:{parts[2]}"
    # Pre-25 `docker save` layout: <id>/layer.tar, <id>.json
    return name


def gzip_stream_size(stream: IO[bytes], length: int, level: int = 6, chunk_size: int = 1 << 20) -> int:
    """Gzip `length` bytes of `stream` and return the compressed size (registry download estimate)."""
    counter = _CountingWriter()
    remaining = length
    with gzip.GzipFile(fileobj=counter, mode="wb", compresslevel=level, mtime=0) as gz:
        while remaining > 0:
            chunk = stream.read(min(chunk_size, remaining))
            if not chunk:
                break
            gz.write(chunk)
            remaining -= len(chunk)
    return counter.count


class _CountingWriter:
    def __init__(self) -> None:
        self.count = 0

    def write(self, data: bytes) -> int:
        self.count += len(data)
        return len(data)

    def flush(self) -> None:
        pass
