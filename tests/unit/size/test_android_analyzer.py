import hashlib
import zipfile

from pathlib import Path
from typing import cast

import pytest

from launchpad.artifacts.android.apk import APK
from launchpad.artifacts.artifact import AndroidArtifact
from launchpad.artifacts.artifact_factory import ArtifactFactory
from launchpad.size.analyzers.android import AndroidAnalyzer
from launchpad.size.models.treemap import TreemapType
from launchpad.size.treemap.treemap_builder import TreemapBuilder
from launchpad.utils.file_utils import to_nearest_block_size


def _write_apk(apk_path: Path, entries: dict[str, bytes]) -> APK:
    with zipfile.ZipFile(apk_path, "w") as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return APK(apk_path)


@pytest.fixture
def android_analyzer() -> AndroidAnalyzer:
    return AndroidAnalyzer()


class TestAndroidAnalyzer:
    def test_analyze_with_duplicate_detection(self, hn_apk: Path, android_analyzer: AndroidAnalyzer) -> None:
        """Test that Android analyzer includes duplicate file detection."""
        artifact = ArtifactFactory.from_path(hn_apk)
        android_artifact = cast(AndroidArtifact, artifact)
        results = android_analyzer.analyze(android_artifact)

        assert results.app_info.name == "Hacker News"
        assert results.app_info.app_id == "com.emergetools.hackernews"
        assert results.file_analysis is not None
        assert len(results.file_analysis.files) > 0

        assert results.insights is not None
        assert results.insights.duplicate_files is not None
        assert results.insights.multiple_native_library_archs is not None

        duplicate_insight = results.insights.duplicate_files
        assert hasattr(duplicate_insight, "groups")
        assert hasattr(duplicate_insight, "total_savings")
        assert isinstance(duplicate_insight.total_savings, int)
        assert duplicate_insight.total_savings == 51709

        multiple_native_library_archs_insight = results.insights.multiple_native_library_archs
        assert hasattr(multiple_native_library_archs_insight, "files")
        assert hasattr(multiple_native_library_archs_insight, "total_savings")
        assert isinstance(multiple_native_library_archs_insight.total_savings, int)
        assert multiple_native_library_archs_insight.total_savings == 1891208

    def test_duplicate_files_have_hashes(self, hn_apk: Path, android_analyzer: AndroidAnalyzer) -> None:
        """Test that all files have MD5 hashes for duplicate detection."""
        artifact = ArtifactFactory.from_path(hn_apk)
        android_artifact = cast(AndroidArtifact, artifact)
        results = android_analyzer.analyze(android_artifact)

        for file_info in results.file_analysis.files:
            assert file_info.hash is not None
            assert len(file_info.hash) > 0

    def test_get_file_analysis_merges_multiple_dex_files_in_debug_apk(
        self, debug_apk: Path, android_analyzer: AndroidAnalyzer
    ) -> None:
        """Multi-dex APKs should sum all DEX file sizes into the single Dex entry."""
        with zipfile.ZipFile(debug_apk) as zf:
            dex_sizes = [info.file_size for info in zf.infolist() if info.filename.endswith(".dex")]

        assert len(dex_sizes) > 1
        expected_dex_size = sum(dex_sizes)

        file_analysis = android_analyzer._get_file_analysis([APK(debug_apk)])
        dex_entries = [f for f in file_analysis.files if f.path == "Dex"]

        assert len(dex_entries) == 1
        dex_info = dex_entries[0]
        assert dex_info.size == expected_dex_size
        assert dex_info.file_type == "dex"
        assert dex_info.treemap_type == TreemapType.DEX
        assert dex_info.hash == ""

        breakdown = TreemapBuilder(app_name="Debug", platform="android")._calculate_category_breakdown(file_analysis)
        assert breakdown["dex"]["size"] == to_nearest_block_size(expected_dex_size, 4 * 1024)

    def test_get_file_analysis_merges_dex_files_across_apks(
        self, tmp_path: Path, android_analyzer: AndroidAnalyzer
    ) -> None:
        """DEX files across multiple APKs should accumulate into one merged Dex entry."""
        base_apk = _write_apk(
            tmp_path / "base.apk",
            {
                "classes.dex": b"a" * 120,
                "classes2.dex": b"b" * 80,
                "res/raw/data.bin": b"x" * 50,
            },
        )
        split_apk = _write_apk(
            tmp_path / "split.apk",
            {
                "classes.dex": b"c" * 45,
                "res/raw/data.bin": b"y" * 25,
            },
        )

        file_analysis = android_analyzer._get_file_analysis([base_apk, split_apk])
        by_path = {f.path: f for f in file_analysis.files}

        assert by_path["Dex"].size == 245
        assert by_path["Dex"].hash == ""
        assert by_path["Dex"].treemap_type == TreemapType.DEX
        assert by_path["res/raw/data.bin"].size == 75
        assert by_path["res/raw/data.bin"].hash == ""

    def test_get_file_analysis_single_dex_preserves_hash(
        self, tmp_path: Path, android_analyzer: AndroidAnalyzer
    ) -> None:
        """A single DEX file keeps its size and MD5 hash."""
        dex_bytes = b"single-dex-payload"
        apk = _write_apk(
            tmp_path / "single.apk",
            {
                "classes.dex": dex_bytes,
                "AndroidManifest.xml": b"manifest",
            },
        )

        file_analysis = android_analyzer._get_file_analysis([apk])
        by_path = {f.path: f for f in file_analysis.files}

        assert by_path["Dex"].size == len(dex_bytes)
        assert by_path["Dex"].hash == hashlib.md5(dex_bytes).hexdigest()
        assert by_path["Dex"].treemap_type == TreemapType.DEX

    def test_get_file_analysis_without_dex_or_apks(self, tmp_path: Path, android_analyzer: AndroidAnalyzer) -> None:
        """Empty APK lists and APKs without DEX files produce no synthetic Dex entry."""
        assert android_analyzer._get_file_analysis([]).items == []

        asset_bytes = b"config-data"
        apk = _write_apk(tmp_path / "nodex.apk", {"assets/config.txt": asset_bytes})
        file_analysis = android_analyzer._get_file_analysis([apk])
        by_path = {f.path: f for f in file_analysis.files}

        assert "Dex" not in by_path
        assert by_path["assets/config.txt"].size == len(asset_bytes)
        assert by_path["assets/config.txt"].hash == hashlib.md5(asset_bytes).hexdigest()
