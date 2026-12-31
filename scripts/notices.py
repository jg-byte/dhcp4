# SPDX-License-Identifier: GPL-3.0-only

"""Build and verify the notices shipped with a static dhcp4 release."""

import argparse
import gzip
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile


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
    # Keep host paths, timestamps and file owners out of the release artifact.
    with path.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as archive:
            for name, data in sorted(files.items()):
                entry = tarfile.TarInfo(f"THIRD_PARTY_NOTICES/{name}")
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))


def verify_bundle(path, files):
    expected = {f"THIRD_PARTY_NOTICES/{name}": data for name, data in files.items()}
    # Read through the gzip trailer, even if tar reaches its end marker first.
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(path.read_bytes())), mode="r:") as archive:
        for entry in archive:
            if not entry.isfile() or entry.name not in expected:
                raise ValueError(f"unexpected notice: {entry.name}")
            if archive.extractfile(entry).read() != expected.pop(entry.name):
                raise ValueError(f"incorrect notice: {entry.name}")
    if expected:
        raise ValueError(f"missing notices: {', '.join(sorted(expected))}")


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
    except (ValueError, OSError, tarfile.TarError, EOFError) as error:
        parser.error(str(error))
