"""End-to-end analysis of synthetic `docker save` and OCI-layout tarballs."""

import gzip
import hashlib
import io
import json
import struct
import tarfile

from pathlib import Path

import pytest

from launchpad.artifacts.artifact_factory import ArtifactFactory
from launchpad.artifacts.docker.docker_image import DockerImage, is_image_tarball
from launchpad.parsers.elf.elf_sections import parse_elf_sections
from launchpad.size.models.docker import DockerAnalysisResults
from launchpad.size.models.treemap import TreemapType
from launchpad.size.runner import do_size


def make_elf(sections: dict[str, int]) -> bytes:
    """Build a minimal little-endian ELF64 shared object with the given section names and sizes."""
    names = ["", *sections, ".shstrtab"]
    shstrtab = b"\x00".join(n.encode() for n in names) + b"\x00"
    name_offsets = []
    offset = 0
    for n in names:
        name_offsets.append(offset)
        offset += len(n) + 1

    body = bytearray(64)
    section_offsets = []
    for size in sections.values():
        section_offsets.append(len(body))
        body += b"\xab" * size
    shstrtab_offset = len(body)
    body += shstrtab
    shoff = len(body)

    headers = [struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    for i, size in enumerate(sections.values()):
        headers.append(struct.pack("<IIQQQQIIQQ", name_offsets[i + 1], 1, 0, 0, section_offsets[i], size, 0, 0, 1, 0))
    headers.append(struct.pack("<IIQQQQIIQQ", name_offsets[-1], 3, 0, 0, shstrtab_offset, len(shstrtab), 0, 0, 1, 0))
    body += b"".join(headers)

    ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9
    header = ident + struct.pack(
        "<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, shoff, 0, 64, 56, 0, 64, len(headers), len(headers) - 1
    )
    body[:64] = header
    return bytes(body)


def layer_tar(entries: list[tuple[str, bytes | None]]) -> bytes:
    """Entries are (path, content); content None means a directory."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for path, content in entries:
            info = tarfile.TarInfo(path)
            if content is None:
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            else:
                info.size = len(content)
                tf.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def write_image(
    path: Path,
    layers: list[tuple[str, bytes]],
    *,
    docker_manifest: bool = True,
    gzip_layers: bool = False,
    repo_tag: str = "example.com/team/app:1.2.3",
) -> Path:
    """Write an image tarball. `layers` are (created_by, uncompressed layer tar)."""
    blobs: dict[str, bytes] = {}
    diff_ids = []
    layer_descs = []
    for _, raw in layers:
        diff_ids.append(_sha(raw))
        blob = gzip.compress(raw, mtime=0) if gzip_layers else raw
        digest = _sha(blob)
        blobs[digest] = blob
        media_type = "application/vnd.oci.image.layer.v1.tar" + ("+gzip" if gzip_layers else "")
        layer_descs.append({"mediaType": media_type, "digest": digest, "size": len(blob)})

    history = []
    for created_by, _ in layers:
        history.append({"created_by": "ENV FOO=bar", "empty_layer": True})
        history.append({"created_by": created_by})
    config = json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "created": "2026-12-01T00:00:00Z",
            "rootfs": {"type": "layers", "diff_ids": diff_ids},
            "history": history,
        }
    ).encode()
    config_digest = _sha(config)
    blobs[config_digest] = config

    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config_digest},
            "layers": layer_descs,
        }
    ).encode()
    manifest_digest = _sha(manifest)
    blobs[manifest_digest] = manifest

    files: dict[str, bytes] = {f"blobs/sha256/{d.split(':')[1]}": data for d, data in blobs.items()}
    files["oci-layout"] = b'{"imageLayoutVersion": "1.0.0"}'
    files["index.json"] = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                # A platform that wasn't exported, as multi-arch `docker save` produces.
                {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": _sha(b"missing")},
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": manifest_digest,
                    "annotations": {"io.containerd.image.name": repo_tag},
                },
            ],
        }
    ).encode()
    if docker_manifest:
        files["manifest.json"] = json.dumps(
            [
                {
                    "Config": f"blobs/sha256/{config_digest.split(':')[1]}",
                    "RepoTags": [repo_tag],
                    "Layers": [f"blobs/sha256/{d['digest'].split(':')[1]}" for d in layer_descs],
                }
            ]
        ).encode()

    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return path


FIXTURE_BIG = b"F" * 50_000
UNSTRIPPED_ELF = make_elf({".text": 4096, ".debug_info": 40_000, ".symtab": 8_000, ".strtab": 2_000})
STRIPPED_ELF = make_elf({".text": 4096})
SHARED = b"S" * 20_000


def standard_layers() -> list[tuple[str, bytes]]:
    return [
        (
            "/bin/sh -c apt-get update && apt-get install -y build-essential",
            layer_tar(
                [
                    ("usr", None),
                    ("usr/lib/libfoo.so.1", UNSTRIPPED_ELF),
                    ("usr/bin/tool", STRIPPED_ELF),
                    ("usr/include/foo.h", b"h" * 3_000),
                    ("usr/share/doc/foo/README", b"d" * 1_500),
                    ("var/lib/apt/lists/deb.debian.org_dists", b"a" * 7_000),
                    ("etc/config", b"version=1"),
                ]
            ),
        ),
        (
            "COPY tests/ ./tests/ # buildkit",
            layer_tar([("app/tests/fixture.bin", FIXTURE_BIG), ("app/src/main.py", SHARED)]),
        ),
        (
            "RUN |1 TEST_BUILD=false /bin/sh -c rm -rf app/tests && echo 2 > etc/config",
            layer_tar([("app/.wh.tests", b""), ("etc/config", b"version=2")]),
        ),
        (
            "RUN /bin/sh -c chown -R app:app /app",
            layer_tar([("app/src/main.py", SHARED), ("app/vendor/copy.py", SHARED)]),
        ),
    ]


@pytest.fixture
def image_tar(tmp_path: Path) -> Path:
    return write_image(tmp_path / "image.tar", standard_layers())


def _analyze(path: Path, **flags) -> DockerAnalysisResults:
    results = do_size(path, **flags)
    assert isinstance(results, DockerAnalysisResults)
    return results


def test_factory_detects_image_tarball(image_tar: Path):
    assert is_image_tarball(image_tar)
    assert isinstance(ArtifactFactory.from_path(image_tar), DockerImage)


def test_plain_tar_is_not_an_image(tmp_path: Path):
    path = tmp_path / "plain.tar"
    path.write_bytes(layer_tar([("hello.txt", b"hi")]))
    assert not is_image_tarball(path)


def test_image_metadata(image_tar: Path):
    results = _analyze(image_tar)
    info = results.app_info
    assert info.app_id == "example.com/team/app"
    assert info.version == "1.2.3"
    assert info.architecture == "amd64"
    assert [layer.created_by for layer in results.layers] == [
        "RUN apt-get update && apt-get install -y build-essential",
        "COPY tests/ ./tests/",
        "RUN rm -rf app/tests && echo 2 > etc/config",
        "RUN chown -R app:app /app",
    ]


def test_sizes_and_waste(image_tar: Path):
    results = _analyze(image_tar)
    layer_sizes = [layer.size for layer in results.layers]
    assert results.install_size == sum(layer_sizes)
    assert results.layers[1].size == len(FIXTURE_BIG) + len(SHARED)
    # fixture deleted by layer 2, main.py rewritten identically by layer 3
    assert results.layers[1].wasted_size == len(FIXTURE_BIG) + len(SHARED)
    assert results.layers[0].wasted_size == len(b"version=1")
    assert all(layer.download_size_estimated for layer in results.layers)
    assert 0 < results.download_size < results.install_size + 4096 * len(results.layers)


def test_shadowed_files_insight(image_tar: Path):
    insight = _analyze(image_tar).insights.shadowed_files
    assert insight is not None
    by_path = {f.file_path: f for g in insight.groups for f in g.files}
    assert by_path["app/tests/fixture.bin"].reason == "deleted"
    assert by_path["app/tests/fixture.bin"].hidden_by_layer == 2
    assert by_path["app/src/main.py"].reason == "metadata_only"
    assert by_path["etc/config"].reason == "overwritten"
    assert insight.groups[0].name.startswith("#1 COPY tests/")


def test_file_insights(image_tar: Path):
    insights = _analyze(image_tar).insights
    assert insights is not None

    assert insights.unstripped_binaries is not None
    [binary] = insights.unstripped_binaries.files
    assert binary.file_path == "usr/lib/libfoo.so.1"
    assert binary.debug_sections_savings == 40_000
    assert binary.symbol_table_savings == 10_000

    assert [f.file_path for f in insights.package_caches.files] == ["var/lib/apt/lists/deb.debian.org_dists"]
    assert [f.file_path for f in insights.development_files.files] == ["usr/include/foo.h"]
    assert [f.file_path for f in insights.documentation.files] == ["usr/share/doc/foo/README"]

    assert insights.duplicate_files is not None
    [group] = insights.duplicate_files.groups
    assert {f.file_path for f in group.files} == {"app/src/main.py", "app/vendor/copy.py"}


def test_treemap_groups_by_layer(image_tar: Path):
    treemap = _analyze(image_tar).treemap
    assert treemap is not None
    assert treemap.platform == "docker"
    layers = treemap.root.children
    assert all(node.type == TreemapType.LAYERS for node in layers)
    assert sum(node.size for node in layers) == treemap.root.size

    tests_layer = next(node for node in layers if node.name.startswith("#1"))
    # app/ -> {tests/fixture.bin, src/main.py}: both shadowed
    leaves = []
    stack = list(tests_layer.children)
    while stack:
        node = stack.pop()
        stack.extend(node.children)
        if not node.is_dir:
            leaves.append(node)
    assert {leaf.type for leaf in leaves} == {TreemapType.WASTED}
    assert all(leaf.flagged_insights[0].key == "shadowed_files" for leaf in leaves)


def test_oci_layout_with_gzip_layers(tmp_path: Path):
    path = write_image(tmp_path / "oci.tar", standard_layers(), docker_manifest=False, gzip_layers=True)
    results = _analyze(path)
    assert results.app_info.name == "example.com/team/app:1.2.3"
    assert not any(layer.download_size_estimated for layer in results.layers)
    assert results.insights.shadowed_files is not None
    assert results.layers[1].wasted_size == len(FIXTURE_BIG) + len(SHARED)


def test_skip_download_size(image_tar: Path):
    results = _analyze(image_tar, skip_download_size=True)
    assert not any(layer.download_size_estimated for layer in results.layers)


def test_results_serialize(image_tar: Path):
    data = _analyze(image_tar).to_dict()
    json.dumps(data)
    assert data["treemap"]["platform"] == "docker"
    assert data["insights"]["shadowed_files"]["groups"][0]["files"][0]["reason"] in ("deleted", "metadata_only")


def test_elf_parser_on_synthetic_binary():
    info = parse_elf_sections(UNSTRIPPED_ELF)
    assert info is not None
    assert info.is_executable_or_shared
    assert info.debug_size == 40_000
    assert info.symtab_size == 10_000
    assert parse_elf_sections(b"\x7fELF" + b"\x00" * 10) is None
