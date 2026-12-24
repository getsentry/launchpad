"""Union-filesystem model of a container image's layers.

Applies layers in order following the OCI image spec: later files overwrite earlier ones, `.wh.<name>`
deletes `<name>` from lower layers, and `.wh..wh..opq` hides everything lower layers put in its directory.
Every regular file ever shipped is kept as a `FileRecord`; the ones not visible in the final image are
marked with the layer that hid them, which is exactly the space wasted by the layering.
"""

from __future__ import annotations

import posixpath

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Literal

WHITEOUT_PREFIX = ".wh."
OPAQUE_WHITEOUT = ".wh..wh..opq"

FileKind = Literal["file", "symlink", "hardlink"]
HideReason = Literal["deleted", "overwritten", "metadata_only"]


@dataclass(eq=False)
class FileRecord:
    path: str
    layer: int
    size: int
    kind: FileKind = "file"
    hash: str | None = None
    elf_debug_size: int = 0
    elf_symtab_size: int = 0
    is_elf: bool = False
    hidden_by: int | None = None
    hide_reason: HideReason | None = None

    @property
    def visible(self) -> bool:
        return self.hidden_by is None


def normalize_layer_path(name: str) -> str | None:
    """Normalize a tar member name to a path relative to the image root, or None for the root itself.

    `..` is clamped at the root the way container runtimes apply layers. Paths are only used as keys,
    never to touch the local filesystem.
    """
    path = posixpath.normpath("/" + name).lstrip("/")
    return path or None


@dataclass
class ImageFilesystem:
    layers: list[list[FileRecord]] = field(default_factory=list)
    _merged: dict[str, FileRecord] = field(default_factory=dict)
    _children: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))

    def start_layer(self) -> int:
        self.layers.append([])
        return len(self.layers) - 1

    def add(self, record: FileRecord) -> None:
        previous = self._merged.get(record.path)
        if previous is not None:
            same_content = (
                previous.kind == "file"
                and record.kind == "file"
                and previous.size > 0
                and previous.size == record.size
                and previous.hash is not None
                and previous.hash == record.hash
            )
            self._hide(previous, record.layer, "metadata_only" if same_content else "overwritten")
        else:
            # A file replacing a directory hides everything below it.
            self._hide_subtree(record.path, record.layer, "overwritten", below_layer=record.layer + 1)

        self.layers[record.layer].append(record)
        self._merged[record.path] = record
        self._index(record.path)

    def add_directory(self, path: str, layer: int) -> None:
        previous = self._merged.get(path)
        if previous is not None:
            self._hide(previous, layer, "overwritten")
        self._index(path)

    def whiteout(self, path: str, layer: int) -> None:
        """Apply a whiteout entry (e.g. `etc/.wh.foo` or `etc/.wh..wh..opq`) found in `layer`."""
        directory, name = posixpath.split(path)
        if name == OPAQUE_WHITEOUT:
            self._hide_subtree(directory, layer, "deleted", below_layer=layer)
            return
        target = posixpath.join(directory, name[len(WHITEOUT_PREFIX) :])
        previous = self._merged.get(target)
        if previous is not None and previous.layer < layer:
            self._hide(previous, layer, "deleted")
        self._hide_subtree(target, layer, "deleted", below_layer=layer)

    def visible_files(self) -> Iterator[FileRecord]:
        return iter(self._merged.values())

    def all_files(self) -> Iterator[FileRecord]:
        for records in self.layers:
            yield from records

    def _hide(self, record: FileRecord, layer: int, reason: HideReason) -> None:
        record.hidden_by = layer
        record.hide_reason = reason
        if self._merged.get(record.path) is record:
            del self._merged[record.path]

    def _hide_subtree(self, root: str, layer: int, reason: HideReason, *, below_layer: int) -> None:
        """Hide visible files strictly below `root` that came from layers before `below_layer`.

        The child index may hold stale paths of already-hidden files; they're skipped via `_merged`.
        """
        stack = list(self._children.get(root, ()))
        while stack:
            path = stack.pop()
            record = self._merged.get(path)
            if record is not None:
                if record.layer < below_layer:
                    self._hide(record, layer, reason)
            elif path in self._children:
                stack.extend(self._children[path])

    def _index(self, path: str) -> None:
        parent = posixpath.dirname(path)
        while True:
            children = self._children[parent]
            if path in children:
                return
            children.add(path)
            if not parent:
                return
            path, parent = parent, posixpath.dirname(parent)
