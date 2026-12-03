from pathlib import Path

import pytest

from launchpad.utils.java import find_jar, find_java, find_keytool


def test_find_java_prefers_java_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    java_home = tmp_path / "jdk"
    (java_home / "bin").mkdir(parents=True)
    (java_home / "bin" / "java").touch()
    (java_home / "bin" / "keytool").touch()

    on_path = tmp_path / "bin"
    on_path.mkdir()
    (on_path / "java").touch()
    (on_path / "java").chmod(0o755)

    monkeypatch.setenv("JAVA_HOME", str(java_home))
    monkeypatch.setenv("PATH", str(on_path))

    assert find_java() == str(java_home / "bin" / "java")
    assert find_keytool() == str(java_home / "bin" / "keytool")


def test_find_keytool_resolves_a_symlinked_java(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Debian reaches the JVM through an update-alternatives symlink, and an image that
    copies a JVM in has no keytool beside that symlink - only the real directory holds both."""
    jvm_bin = tmp_path / "jvm" / "bin"
    jvm_bin.mkdir(parents=True)
    for name in ("java", "keytool"):
        (jvm_bin / name).touch()
        (jvm_bin / name).chmod(0o755)

    link_dir = tmp_path / "bin"
    link_dir.mkdir()
    (link_dir / "java").symlink_to(jvm_bin / "java")

    monkeypatch.delenv("JAVA_HOME", raising=False)
    monkeypatch.setenv("PATH", str(link_dir))

    assert find_java() == str(link_dir / "java")
    assert find_keytool() == str(jvm_bin / "keytool")


def test_find_jar_only_sees_jars_deps_made_executable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    installed = bin_dir / "bundletool.jar"
    installed.touch()
    installed.chmod(0o755)  # the mode scripts/deps installs, and asserts afterwards
    unmarked = bin_dir / "stripped.jar"
    unmarked.touch()
    monkeypatch.setenv("PATH", f"/nonexistent:{bin_dir}")

    assert find_jar("bundletool.jar") == str(installed)
    with pytest.raises(FileNotFoundError):
        find_jar("stripped.jar")
    with pytest.raises(FileNotFoundError):
        find_jar("missing.jar")
