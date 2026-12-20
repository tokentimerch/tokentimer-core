"""Stage the generic agent archive without running any packaged files."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("extract", "repack"))
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--stage", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    spec = importlib.util.spec_from_file_location(
        "signing_archive", Path(__file__).with_name("windows-signing-pilot-archive.py"))
    archive_tools = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(archive_tools)

    name = f"tokentimer-agent-{args.version}.tgz"
    if not archive_tools.BINDING.VERSION.fullmatch(args.version) or args.archive.name != name:
        raise ValueError("Invalid generic agent archive name")
    archive = archive_tools.read_bounded(args.archive, archive_tools.BINDING.MAX_ARCHIVE)
    if hashlib.sha256(archive).hexdigest() != args.sha256:
        raise ValueError("Agent archive digest differs from the producer")
    members = archive_tools.read_members(archive)
    package = json.loads(next(data for entry, _, data in members if entry == "package/package.json"),
                         object_pairs_hook=archive_tools.BINDING._unique)
    if (package.get("name") != "@tokentimer/agent" or package.get("private") is not True
            or package.get("version") != args.version):
        raise ValueError("Agent archive contains a different package or version")

    if args.operation == "extract":
        archive_tools.extract(members, args.stage)
        return

    if args.output is None or args.output.name != name:
        parser.error("repack requires the final generic archive path")
    # Use the same selector as signing and receipt verification. Repacking
    # still compares every staged file with its reviewed unsigned bytes.
    targets = json.loads(subprocess.check_output([
        "node", "-e",
        "const path = require('node:path'); "
        "const root = process.argv[2]; "
        "const files = require(process.argv[1]).collect(root, 'generic'); "
        "process.stdout.write(JSON.stringify(files.map(file => path.relative(root, file).split(path.sep).join('/'))));",
        str(Path(__file__).resolve().with_name("windows-signing-targets.cjs")),
        str(args.stage.absolute() / "package"),
    ]))
    archive_tools.repack(members, args.stage, targets, args.output, expected_count=len(targets))
    digest = hashlib.sha256(archive_tools.read_bounded(args.output, archive_tools.BINDING.MAX_ARCHIVE)).hexdigest()
    with args.output.with_name(name + ".sha256").open("x", encoding="ascii", newline="\n") as checksum:
        checksum.write(f"{digest}  {name}\n")
    print(digest)


if __name__ == "__main__":
    main()
