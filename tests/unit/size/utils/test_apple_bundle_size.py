"""Tests for the Apple bundle size helpers."""

import os

from pathlib import Path

from launchpad.size.utils.apple_bundle_size import _zip_metadata_size_for_bundle


def _framework_bundle(tmp_path: Path) -> Path:
    """A bundle shaped like a signed app: nested framework, version symlinks, a dead link."""
    bundle = tmp_path / "Test.app"
    versions = bundle / "Frameworks" / "Foo.framework" / "Versions"
    (versions / "A").mkdir(parents=True)
    (versions / "A" / "Foo").write_bytes(b"binary" * 200)
    (bundle / "Info.plist").write_text("<plist/>")
    os.symlink("A", versions / "Current")
    os.symlink("Versions/Current/Foo", versions.parent / "Foo")
    os.symlink("nowhere", bundle / "dangling")
    return bundle


def test_zip_metadata_size_matches_info_zip(tmp_path: Path) -> None:
    """The estimate has to stay what `zip -r` actually produced, to the byte.

    2022 is the measured `zip -r` metadata size for this tree: ten entries, counting
    both Versions/A and the Versions/Current symlink it is reached through, and
    skipping the dangling symlink. Changing this number changes reported download
    sizes, so it is pinned rather than recomputed from the constants.
    """
    assert _zip_metadata_size_for_bundle(_framework_bundle(tmp_path)) == 2022


def test_zip_metadata_size_survives_a_symlink_loop(tmp_path: Path) -> None:
    """A link pointing at its own parent must not send the walk around forever."""
    bundle = _framework_bundle(tmp_path)
    os.symlink(".", bundle / "loop")

    assert _zip_metadata_size_for_bundle(bundle) == 2022
