"""Locating the Java runtime and the jars launchpad shells out to.

The jars are invoked directly with ``java -jar`` rather than through the shell launchers
that ship with them, so they work in the distroless image where there is no shell.
"""

import os
import shutil

from pathlib import Path


def _require(path: str | None, missing: str) -> str:
    """Return ``path``, or raise ``FileNotFoundError`` naming what to do about it."""
    if path is None:
        raise FileNotFoundError(missing)
    return path


def find_java() -> str:
    """Return the path to the ``java`` executable.

    Honors ``JAVA_HOME`` first, then falls back to ``PATH``. The ``JAVA_HOME`` branch is
    for local development on macOS, where Homebrew's ``openjdk`` is keg-only and so stays
    off ``PATH`` while ``/usr/bin/java`` is a stub with no JVM behind it.
    """
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        candidate = Path(java_home) / "bin" / "java"
        if candidate.is_file():
            return str(candidate)

    return _require(shutil.which("java"), "java not found in JAVA_HOME or PATH")


def find_keytool() -> str:
    """Return the path to ``keytool``, preferring the one next to the resolved ``java``.

    Resolving matters: Debian points ``/usr/bin/java`` at the JVM through
    update-alternatives, and an image that copies a JVM in has no ``/usr/bin/keytool`` at
    all, so only the real JVM directory is sure to hold both.
    """
    sibling = Path(find_java()).resolve().with_name("keytool")
    if sibling.is_file():
        return str(sibling)

    return _require(shutil.which("keytool"), "keytool not found next to java or in PATH")


def find_jar(name: str) -> str:
    """Return the path to ``name`` (e.g. ``bundletool.jar``) from the ``PATH`` directories.

    ``scripts/deps`` installs the jars executable into a directory on ``PATH`` and asserts
    that mode afterwards, so ``which`` finds them.
    """
    return _require(shutil.which(name), f"{name} not found in any PATH directory; run scripts/deps")
