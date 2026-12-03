import os
import sys

from pathlib import Path
from typing import Callable

import pytest

from launchpad.utils.android import jar_cli


@pytest.mark.parametrize(
    ("entry_point", "jar", "jvm_args"),
    [
        (jar_cli.bundletool, "bundletool.jar", []),
        # apksigner's launcher gave the JVM a 1 GB heap; nothing else pins that now
        (jar_cli.apksigner, "apksigner.jar", ["-Xmx1024M"]),
    ],
)
def test_entry_point_execs_the_jar(
    entry_point: Callable[[], None],
    jar: str,
    jvm_args: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("java", "bundletool.jar", "apksigner.jar"):
        (bin_dir / name).touch()
        (bin_dir / name).chmod(0o755)
    monkeypatch.delenv("JAVA_HOME", raising=False)
    monkeypatch.setenv("PATH", str(bin_dir))

    calls: list[tuple[str, list[str]]] = []
    monkeypatch.setattr(os, "execv", lambda path, argv: calls.append((path, argv)))
    monkeypatch.setattr(sys, "argv", ["cmd", "verify", "app.apk"])

    entry_point()

    java = str(bin_dir / "java")
    assert calls == [(java, [java, *jvm_args, "-jar", str(bin_dir / jar), "verify", "app.apk"])]
