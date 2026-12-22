# SPDX-License-Identifier: GPL-3.0-only

"""Emit a GitHub Actions tag output only when the package version increases."""

import re
import sys
import tomllib


def version(path):
    with open(path, "rb") as manifest:
        value = tomllib.load(manifest)["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        raise SystemExit(f"Expected a stable MAJOR.MINOR.PATCH version, got {value}")
    return tuple(map(int, value.split(".")))


previous = version(sys.argv[1])
current = version("Cargo.toml")
if current < previous:
    raise SystemExit("Package version cannot decrease")
if current > previous:
    print("tag=v" + ".".join(map(str, current)))
