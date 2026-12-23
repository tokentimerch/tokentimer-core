"""Stage the generic or amd64 bundled agent archive without running any packaged files."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess

spec = importlib.util.spec_from_file_location(
    "signing_archive", Path(__file__).with_name("windows-signing-pilot-archive.py"))
archive_tools = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive_tools)

AMD64_BUNDLED_RUNTIME = "package/runtime/amd64/node.exe"


def check_amd64_bundle(members, package):
    """Require the bundled-runtime flag and the pinned amd64 node.exe digest."""
    if package.get("windowsBundledRuntime") is not True:
        raise ValueError("Bundled amd64 archive does not declare windowsBundledRuntime")
    pinned = archive_tools.SBOM.POLICY["amd64"][2]
    runtime = next((data for entry, _, data in members if entry == AMD64_BUNDLED_RUNTIME), None)
    if runtime is None or hashlib.sha256(runtime).hexdigest() != pinned:
        raise ValueError("Bundled amd64 runtime does not match the pinned digest")


def write_generic_inventory(archive, name, version, source_commit, output):
    """List the archive and every packaged file for the publisher to sign."""
    files = [{"path": entry, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
             for entry, _, data in archive_tools.read_members(archive) if data is not None]
    inventory = {
        "schemaVersion": 1, "sourceCommit": source_commit, "version": version, "architecture": "generic",
        "archive": {"name": name, "sha256": hashlib.sha256(archive).hexdigest()},
        "files": sorted(files, key=lambda file: file["path"]),
    }
    with output.open("x", encoding="ascii", newline="\n") as stream:
        stream.write(json.dumps(inventory, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("extract", "repack"))
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--architecture", choices=("generic", "amd64"), default="generic")
    parser.add_argument("--stage", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--inventory-commit", help="also write the inventory of the generic archive built from this commit")
    args = parser.parse_args()

    if args.inventory_commit is not None and (args.operation != "repack" or args.architecture != "generic"
                                              or not archive_tools.BINDING.COMMIT.fullmatch(args.inventory_commit)):
        parser.error("--inventory-commit requires repack of the generic archive and a full commit SHA")
    if not archive_tools.BINDING.VERSION.fullmatch(args.version):
        raise ValueError("Invalid agent version")
    name = f"tokentimer-agent-{args.version}.tgz" if args.architecture == "generic" \
        else f"tokentimer-agent-{args.version}-windows-{args.architecture}.tgz"
    if args.archive.name != name:
        raise ValueError("Invalid agent archive name")
    archive = archive_tools.read_bounded(args.archive, archive_tools.BINDING.MAX_ARCHIVE)
    if hashlib.sha256(archive).hexdigest() != args.sha256:
        raise ValueError("Agent archive digest differs from the producer")
    members = archive_tools.read_members(archive)
    package_bytes = next(data for entry, _, data in members if entry == "package/package.json")
    package = json.loads(package_bytes, object_pairs_hook=archive_tools.BINDING._unique)
    if (package.get("name") != "@tokentimer/agent" or package.get("private") is not True
            or package.get("version") != args.version):
        raise ValueError("Agent archive contains a different package or version")
    if args.architecture == "amd64":
        check_amd64_bundle(members, package)

    if args.operation == "extract":
        archive_tools.extract(members, args.stage)
        return

    if args.output is None or args.output.name != name:
        parser.error("repack requires the final archive path")
    # Use the same selector as signing and receipt verification. Repacking
    # still compares every staged file with its reviewed unsigned bytes.
    targets = json.loads(subprocess.check_output([
        "node", "-e",
        "const path = require('node:path'); "
        "const root = process.argv[2]; "
        "const files = require(process.argv[1]).collect(root, process.argv[3]); "
        "process.stdout.write(JSON.stringify(files.map(file => path.relative(root, file).split(path.sep).join('/'))));",
        str(Path(__file__).resolve().with_name("windows-signing-targets.cjs")),
        str(args.stage.absolute() / "package"),
        args.architecture,
    ]))
    archive_tools.repack(members, args.stage, targets, args.output, expected_count=len(targets))
    signed = archive_tools.read_bounded(args.output, archive_tools.BINDING.MAX_ARCHIVE)
    digest = hashlib.sha256(signed).hexdigest()
    with args.output.with_name(name + ".sha256").open("x", encoding="ascii", newline="\n") as checksum:
        checksum.write(f"{digest}  {name}\n")
    if args.inventory_commit is not None:
        write_generic_inventory(signed, name, args.version, args.inventory_commit,
                                args.output.with_name(name.removesuffix(".tgz") + ".inventory.json"))
    print(digest)


if __name__ == "__main__":
    main()
