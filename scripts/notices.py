# SPDX-License-Identifier: GPL-3.0-only

"""Build and verify the notices shipped with a static dhcp4 release."""

import argparse
import json
from pathlib import Path
import re
import subprocess


def read_notice(path):
    data = path.read_bytes()
    if not data.strip():
        raise ValueError(f"empty notice: {path}")
    return data


def package_name(pkg):
    return f"{pkg['name']}-{pkg['version']}"


def crate_notices(report):
    """Reject missing licenses and SPDX fallback text without an upstream file."""
    files = {}
    covered = set()
    for license in report["licenses"]:
        if not license["source_path"] or not license["text"].strip():
            raise ValueError(f"missing upstream license for {license['id']}")
        for use in license["used_by"]:
            name = package_name(use["crate"])
            covered.add(name)
            files[f"crates/{name}/{license['id']}.txt"] = license["text"].encode()

    packages = {package_name(entry["package"]) for entry in report["crates"]}
    if not packages or packages != covered:
        raise ValueError(f"incomplete license report: {sorted(packages ^ covered)}")
    return files


def collect(target, musl):
    rustc = subprocess.check_output(["rustc", "--version"], text=True).strip()
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    rust = Path(sysroot) / "share/doc/rust"
    report = json.loads(subprocess.check_output([
        "cargo-about", "generate", "--frozen", "--fail", "--target", target, "--format", "json",
    ]))
    files = {
        **crate_notices(report),
        "LICENSE": read_notice(Path("LICENSE")),
        "musl/COPYRIGHT": read_notice(musl),
        "rust/COPYRIGHT-library.html": read_notice(rust / "COPYRIGHT-library.html"),
    }
    for path in sorted((rust / "licenses").glob("*.txt")):
        files[f"rust/licenses/{path.name}"] = read_notice(path)
    for license_file in ("MIT.txt", "Apache-2.0.txt", "LLVM-exception.txt", "Unicode-3.0.txt"):
        if f"rust/licenses/{license_file}" not in files:
            raise ValueError(f"missing Rust standard library license: {license_file}")

    index = [
        f"dhcp4 for {target}", "",
        "The project license is in LICENSE. See musl/COPYRIGHT for the C library",
        f"and rust/COPYRIGHT-library.html for the standard library ({rustc}).", "",
        "Cargo dependencies, including build tools and procedural macros",
        "Declared license expressions are listed below. The selected license",
        "texts and additional notices are under crates/.", "",
    ]
    for entry in report["crates"]:
        pkg = entry["package"]
        name = package_name(pkg)
        index.append(f"{name}  {entry['license']}")
        root = Path(pkg["manifest_path"]).parent
        for path in root.iterdir():
            if path.name.upper().startswith(("COPYING", "COPYRIGHT", "NOTICE")):
                files[f"crates/{name}/{path.name}"] = read_notice(path)
        if pkg["name"] == "libsqlite3-sys":
            header = root / "sqlite3/sqlite3.h"
            source = header.read_text(encoding="utf-8")
            version = re.search(r'^#define SQLITE_VERSION\s+"([^"]+)"', source, re.M)
            if not version or "The author disclaims copyright" not in source:
                raise ValueError("review bundled SQLite version and copyright")
            index.append(f"SQLite {version[1]}  Public domain (https://sqlite.org/copyright.html)")
    files["index.txt"] = ("\n".join(index) + "\n").encode()
    return files


def write_bundle(path, files):
    for name, data in files.items():
        dest = path / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)


def verify_bundle(path, files):
    found = {str(f.relative_to(path)) for f in path.rglob("*") if f.is_file()}
    if found != files.keys():
        raise ValueError(f"unexpected or missing notices: {sorted(found ^ files.keys())}")
    for name, data in files.items():
        if (path / name).read_bytes() != data:
            raise ValueError(f"incorrect notice: {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--musl", type=Path, required=True, help="musl COPYRIGHT file")
    parser.add_argument("--check", action="store_true", help="verify an existing bundle")
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    try:
        notices = collect(args.target, args.musl)
        if not args.check:
            write_bundle(args.bundle, notices)
        verify_bundle(args.bundle, notices)
    except (ValueError, OSError) as error:
        parser.error(str(error))
