"""Console entry points standing in for the bundletool and apksigner shell launchers.

``scripts/deps`` installs only the jars now, so ``bundletool ...`` and ``apksigner ...``
would otherwise stop working in a local checkout. These replace the launchers without a
shell, which keeps the commands available in the distroless image too.
"""

import os
import sys

from typing import List

from ..java import find_jar, find_java


def _exec_jar(jar: str, jvm_args: List[str]) -> None:
    java = find_java()
    argv = [java, *jvm_args, "-jar", find_jar(jar), *sys.argv[1:]]
    os.execv(java, argv)


def bundletool() -> None:
    _exec_jar("bundletool.jar", [])


def apksigner() -> None:
    # Same JVM options as the apksigner launcher script we no longer install
    _exec_jar("apksigner.jar", ["-Xmx1024M"])
