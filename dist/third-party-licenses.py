#!/usr/bin/env python3
"""The licences and notices of everything linked into opald and opal.

    dist/third-party-licenses.py > THIRD_PARTY_LICENSES.txt

Release tarballs carry the result. It walks what Cargo.lock resolves for
this machine's target, build-time and test-only crates left out, and collects
every licence, copying and notice file those crates ship. A crate that ships
none must be public domain (CC0) or have its text in dist/licenses/;
anything else fails, so a release can't leave a notice out.
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BINARIES = ("opald", "opal-cli")
NAMES = re.compile(r"^(UN)?LICEN[CS]E|^COPYING|^COPYRIGHT|^NOTICE", re.I)
SOURCE = re.compile(r"\.(rs|py|sh|toml|json|c|h|go|pl)$", re.I)
# Crates without a file of their own -> dist/licenses/<name>.txt
SUPPLIED = {"defmt": "defmt", "defmt-parser": "defmt"}


def run(*cmd):
    return subprocess.check_output(cmd, cwd=ROOT, text=True)


def linked():
    host = re.search(r"^host: (.+)$", run("rustc", "-vV"), re.M).group(1)
    meta = json.loads(
        run("cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", host)
    )
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    todo = [i for i, p in packages.items() if p["name"] in BINARIES and not p["source"]]
    if len(todo) != len(BINARIES):
        sys.exit("couldn't find the binaries' packages")
    seen = set()
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        for dep in nodes[i]["deps"]:
            if any(k["kind"] is None for k in dep["dep_kinds"]):
                todo.append(dep["pkg"])
    found = [packages[i] for i in seen if packages[i]["source"]]
    return sorted(found, key=lambda p: (p["name"], p["version"]))


def read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read().strip()


def texts(package):
    top = os.path.dirname(package["manifest_path"])
    out = []
    for folder, dirs, files in os.walk(top):
        dirs.sort()
        for name in sorted(files):
            if NAMES.match(name) and not SOURCE.search(name):
                out.append(read(os.path.join(folder, name)))
    # A crate from a git workspace: the licence is at the checkout's root.
    if package["source"].startswith("git+"):
        folder = os.path.dirname(top)
        while os.path.basename(os.path.dirname(folder)) and "checkouts" in folder:
            license = os.path.join(folder, "LICENSE")
            if os.path.isfile(license):
                out.append(read(license))
                break
            folder = os.path.dirname(folder)
    return [t for t in out if t]


def main():
    crates = linked()
    by_text = {}
    missing = []
    lines = []
    for p in crates:
        label = f"{p['name']} {p['version']}"
        lines.append(f"  {label}: {p['license'] or 'see below'}")
        found = texts(p)
        if not found and p["name"] in SUPPLIED:
            found = [read(os.path.join(ROOT, "dist/licenses", SUPPLIED[p["name"]] + ".txt"))]
        if not found and p["license"] != "CC0-1.0":
            missing.append(f"{label} ({p['license']}, {p['repository']})")
        for t in found:
            by_text.setdefault(t, []).append(label)
    if missing:
        sys.exit("no licence text for: " + ", ".join(missing))
    by_text.setdefault(
        read(os.path.join(ROOT, "dist/licenses/rust-std.txt")), []
    ).append("The Rust standard library")

    print("Opal's binaries include the software below, under these licences.")
    print("Opal itself is under the MIT licence in LICENSE.\n")
    print("\n".join(lines))
    for text, users in by_text.items():
        print("\n" + "=" * 78)
        print(", ".join(dict.fromkeys(users)))
        print("=" * 78 + "\n")
        print(text)


main()
