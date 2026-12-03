import os
import sys

from pathlib import Path
from typing import List, Tuple

import pytest

from launchpad.utils.android import jar_cli


@pytest.fixture
def fake_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("java", "bundletool.jar", "apksigner.jar"):
        (bin_dir / name).touch()
        (bin_dir / name).chmod(0o755)
    monkeypatch.delenv("JAVA_HOME", raising=False)
    monkeypatch.setenv("PATH", str(bin_dir))
    return bin_dir


def _record_exec(monkeypatch: pytest.MonkeyPatch) -> List[Tuple[str, List[str]]]:
    calls: List[Tuple[str, List[str]]] = []
    monkeypatch.setattr(os, "execv", lambda path, argv: calls.append((path, argv)))
    return calls


def test_bundletool_entry_point_runs_the_jar(fake_tools: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _record_exec(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["bundletool", "build-apks", "--bundle=app.aab"])

    jar_cli.bundletool()

    java = str(fake_tools / "java")
    assert calls == [(java, [java, "-jar", str(fake_tools / "bundletool.jar"), "build-apks", "--bundle=app.aab"])]


def test_apksigner_entry_point_keeps_the_launcher_heap_limit(fake_tools: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _record_exec(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["apksigner", "verify", "app.apk"])

    jar_cli.apksigner()

    java = str(fake_tools / "java")
    expected = [java, "-Xmx1024M", "-jar", str(fake_tools / "apksigner.jar"), "verify", "app.apk"]
    assert calls == [(java, expected)]
