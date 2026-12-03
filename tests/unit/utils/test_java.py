from pathlib import Path

import pytest

from launchpad.utils.java import find_jar, find_java, find_keytool


def test_find_java_prefers_java_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    java = tmp_path / "bin" / "java"
    java.parent.mkdir()
    java.touch()
    keytool = java.with_name("keytool")
    keytool.touch()
    monkeypatch.setenv("JAVA_HOME", str(tmp_path))

    assert find_java() == str(java)
    assert find_keytool() == str(keytool)


def test_find_java_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("JAVA_HOME", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path))

    with pytest.raises(FileNotFoundError):
        find_java()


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


def test_find_jar_searches_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    jar = tmp_path / "bin" / "bundletool.jar"
    jar.parent.mkdir()
    jar.touch()
    jar.chmod(0o755)  # scripts/deps installs the jars executable and asserts that mode
    monkeypatch.setenv("PATH", f"/nonexistent:{jar.parent}")

    assert find_jar("bundletool.jar") == str(jar)
    with pytest.raises(FileNotFoundError):
        find_jar("missing.jar")
