import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("binding", Path(__file__).with_name("windows-release-artifact-binding.py"))
binding = importlib.util.module_from_spec(spec)
spec.loader.exec_module(binding)


def sha(value):
    return hashlib.sha256(value).hexdigest()


def make_archive(items):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as tar:
        for name, value, kind in items:
            entry = tarfile.TarInfo(name)
            entry.type = kind
            entry.size = len(value) if kind == tarfile.REGTYPE else 0
            tar.addfile(entry, io.BytesIO(value) if kind == tarfile.REGTYPE else None)
    return output.getvalue()


class CandidateBindingTests(unittest.TestCase):
    def setUp(self):
        self.params = {"archive_name": "tokentimer-agent-1.2.3-windows-amd64.tgz", "sbom_name": "agent.spdx.json",
                       "version": "1.2.3", "architecture": "amd64", "source_commit": "a" * 40}
        self.archive = make_archive([("package/a.exe", b"signed fixture", tarfile.REGTYPE), ("package/lib/x.js", b"script", tarfile.REGTYPE)])
        self.sbom = b'{"spdxVersion":"SPDX-2.3"}'
        self.doc = {"schemaVersion": 1, "sourceCommit": "a" * 40, "version": "1.2.3", "architecture": "amd64",
                    "archive": {"name": self.params["archive_name"], "sha256": sha(self.archive)},
                    "sbom": {"name": self.params["sbom_name"], "sha256": sha(self.sbom)},
                    "files": [{"path": "package/a.exe", "size": 14, "sha256": sha(b"signed fixture")},
                              {"path": "package/lib/x.js", "size": 6, "sha256": sha(b"script")}]}

    def check(self, archive=None, sbom=None, doc=None, params=None):
        binding.validate_binding(self.archive if archive is None else archive, self.sbom if sbom is None else sbom,
                                 json.dumps(self.doc if doc is None else doc).encode(), **(self.params if params is None else params))

    def test_valid_candidate_and_tampered_inputs(self):
        self.check()
        for changes in ({"archive": self.archive + b"x"}, {"sbom": b"different"},
                        {"params": {**self.params, "source_commit": "b" * 40}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.check(**changes)

    def test_store_qualification_requires_the_reviewed_profile_and_capability_digest(self):
        members = (
            "package/src/capabilities/qualified-capabilities.json",
            "package/src/capabilities/qualified-capabilities.generated.js",
        )
        for profile, other in (("acme-store", "adcs-proof-only"), ("adcs-proof-only", "acme-store")):
            contents = (b"qualified-" + profile.encode(), b"generated-" + profile.encode())
            archive = make_archive([(name, value, tarfile.REGTYPE) for name, value in zip(members, contents)])
            name = self.params["archive_name"].replace(".tgz", f"-qualification-{profile}.tgz")
            pin = sha(("\n".join(sha(value) for value in contents) + "\n").encode("ascii"))
            doc = copy.deepcopy(self.doc)
            doc["archive"] = {"name": name, "sha256": sha(archive)}
            doc["files"] = [{"path": member, "size": len(value), "sha256": sha(value)}
                            for member, value in zip(members, contents)]
            params = {**self.params, "archive_name": name, "expected_profile": profile,
                      "qualification_capabilities_sha256": pin}
            self.check(archive=archive, doc=doc, params=params)
            for changes in ({"qualification_capabilities_sha256": None}, {"expected_profile": None},
                            {"expected_profile": other}, {"expected_profile": "adcs-iis"},
                            {"source_commit": "b" * 40}, {"version": "1.2.4"}, {"architecture": "arm64"},
                            {"archive_name": self.params["archive_name"]}, {"qualification_capabilities_sha256": "b" * 64}):
                with self.subTest(profile=profile, changes=changes), self.assertRaises(ValueError):
                    self.check(archive=archive, doc=doc, params={**params, **changes})
            without_profile = {**self.params, "archive_name": name}
            with self.assertRaises(ValueError):
                self.check(archive=archive, doc=doc, params=without_profile)
            missing = make_archive([(members[0], contents[0], tarfile.REGTYPE)])
            doc["archive"]["sha256"] = sha(missing)
            doc["files"].pop()
            with self.assertRaisesRegex(ValueError, "qualification capability file is missing"):
                self.check(archive=missing, doc=doc, params=params)

    def test_inventory_cannot_omit_or_alter_packaged_files(self):
        for mutation in (lambda x: x["files"].pop(), lambda x: x["files"][0].update(size=15),
                         lambda x: x["files"][1].update(sha256="0" * 64),
                         lambda x: x["files"].append(copy.deepcopy(x["files"][0]))):
            doc = copy.deepcopy(self.doc)
            mutation(doc)
            with self.assertRaises(ValueError):
                self.check(doc=doc)

    def test_unsafe_archive_is_rejected_even_with_matching_archive_digest(self):
        for items in ([('package/../x', b'x', tarfile.REGTYPE)],
                      [('package/a', b'x', tarfile.SYMTYPE)],
                      [('package/a', b'x', tarfile.REGTYPE), ('package/A', b'x', tarfile.REGTYPE)],
                      [('package/CON.txt', b'x', tarfile.REGTYPE)]):
            archive = make_archive(items)
            doc = copy.deepcopy(self.doc)
            doc['archive']['sha256'] = sha(archive)
            with self.subTest(items=items), self.assertRaises(ValueError):
                self.check(archive=archive, doc=doc)

    def test_rejects_data_hidden_after_tar_end_or_in_another_gzip_member(self):
        for archive in (gzip.compress(gzip.decompress(self.archive) + b"hidden"),
                        self.archive + gzip.compress(b"hidden")):
            doc = copy.deepcopy(self.doc)
            doc["archive"]["sha256"] = sha(archive)
            with self.subTest(length=len(archive)), self.assertRaises(ValueError):
                self.check(archive=archive, doc=doc)

    def test_duplicate_json_keys_are_rejected(self):
        raw = json.dumps(self.doc).encode().replace(b'"schemaVersion": 1', b'"schemaVersion": 1, "schemaVersion": 1')
        with self.assertRaises(ValueError):
            binding.validate_binding(self.archive, self.sbom, raw, **self.params)

    def test_cli_emits_only_digest_of_the_validated_inventory_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive_file = root / self.params["archive_name"]
            sbom_file = root / self.params["sbom_name"]
            inventory_file = root / "inventory.json"
            inventory = json.dumps(self.doc).encode()
            archive_file.write_bytes(self.archive)
            sbom_file.write_bytes(self.sbom)
            inventory_file.write_bytes(inventory)
            command = [sys.executable, str(Path(__file__).with_name("windows-release-artifact-binding.py")),
                       "--archive", str(archive_file), "--sbom", str(sbom_file), "--inventory", str(inventory_file),
                       "--version", "1.2.3", "--architecture", "amd64", "--source-commit", "a" * 40]
            good = subprocess.run(command + ["--archive-sha256", sha(self.archive)], capture_output=True, text=True)
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertEqual(good.stdout, sha(inventory) + "\n")
            bad = subprocess.run(command + ["--archive-sha256", "0" * 64], capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(bad.stdout, "")

    def test_inventory_generator_and_independent_binding_agree(self):
        names = ["package/package.json", "package/LICENSE", "package/README.md",
                 "package/bin/tokentimer-agent.js", "package/src/index.js",
                 "package/scripts/install-agent.ps1", "package/src/acme/windows-command.ps1",
                 "package/src/windows-material/connector.ps1",
                 "package/src/windows-cert-store/find-predecessor.ps1",
                 "package/src/windows-cert-store/inspect-pending-request.ps1",
                 "package/src/windows-cert-store/inspect-store.ps1",
                 "package/runtime/LICENSE",
                 "package/runtime/manifest.json", "package/runtime/amd64/node.exe"]
        names += [f"package/bin/{family}-{arch}.exe" for arch in ("amd64", "arm64")
                  for family in ("tokentimer-agent-host", "tokentimer-adcs-chain", "tokentimer-adcs-cmc",
                                 "tokentimer-observed-revocation-windows")]
        files = [(name, name.encode(), tarfile.REGTYPE) for name in names]
        archive = make_archive(files)
        packages = []
        for index, (name, data, _) in enumerate(files):
            if not name.endswith(".exe"):
                continue
            item = {"name": name.rsplit("/", 1)[-1], "SPDXID": f"SPDXRef-exe-{index}",
                    "checksums": [{"algorithm": "SHA256", "checksumValue": sha(data)}]}
            if name.endswith("/node.exe"):
                item["licenseDeclared"] = "MIT"
            packages.append(item)
        sbom = json.dumps({"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
                           "documentNamespace": "https://example.invalid/fixture", "packages": packages}).encode()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive_file = root / self.params["archive_name"]
            sbom_file = root / self.params["sbom_name"]
            output = root / "inventory.json"
            archive_file.write_bytes(archive)
            sbom_file.write_bytes(sbom)
            subprocess.run(["go", "run", ".", "--archive", str(archive_file), "--sbom", str(sbom_file),
                            "--version", self.params["version"], "--architecture", "amd64", "--source-commit", "a" * 40,
                            "--out", str(output)], cwd=Path(__file__).parent / "agent-release-inventory", check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            binding.validate_binding(archive, sbom, output.read_bytes(), **self.params)


class PilotRepackTests(unittest.TestCase):
    def test_repack_changes_only_the_approved_signing_targets(self):
        scripts = Path(__file__).resolve().parent
        spec = importlib.util.spec_from_file_location("pilot_archive", scripts / "windows-signing-pilot-archive.py")
        pilot = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pilot)
        targets = json.loads(subprocess.check_output([
            "node", "-e", "console.log(JSON.stringify(require(process.argv[1]).OWNED))",
            str(scripts / "windows-signing-targets.cjs"),
        ]))
        unsigned_members = [(f"package/{target}", 0o644, b"unsigned") for target in targets]
        runtime = "package/runtime/amd64/node.exe"
        unsigned_members.append((runtime, 0o644, b"upstream runtime"))

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage = root / "stage"
            pilot.extract(unsigned_members, stage)
            for target in targets:
                (stage / "package" / target).write_bytes(b"signed")

            repacked = root / "signed.tgz"
            pilot.repack(unsigned_members, stage, targets, repacked)
            with tarfile.open(repacked, "r:gz") as archive:
                self.assertEqual(archive.getnames(), [name for name, _, _ in unsigned_members])
                for target in targets:
                    self.assertEqual(archive.extractfile(f"package/{target}").read(), b"signed")
                self.assertEqual(archive.extractfile(runtime).read(), b"upstream runtime")

            with self.assertRaisesRegex(ValueError, "distinct signing targets"):
                pilot.repack(unsigned_members, stage, [targets[0], *targets[:-1]], root / "duplicate.tgz")
            (stage / runtime).write_bytes(b"different runtime")
            with self.assertRaisesRegex(ValueError, "Unexpected signing delta"):
                pilot.repack(unsigned_members, stage, targets, root / "modified-runtime.tgz")


    def test_repack_is_deterministic_and_carries_no_gzip_name(self):
        scripts = Path(__file__).resolve().parent
        spec = importlib.util.spec_from_file_location("pilot_archive_det", scripts / "windows-signing-pilot-archive.py")
        pilot = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pilot)
        members = [("package/a.txt", 0o644, b"one"), ("package/b.exe", 0o755, b"two")]
        with tempfile.TemporaryDirectory() as temporary:
            outputs = []
            for name, mtime in (("first", 1_000_000_000), ("second", 2_000_000_000)):
                stage = Path(temporary) / name / "stage"
                stage.parent.mkdir(parents=True)
                pilot.extract(members, stage)
                (stage / "package" / "a.txt").write_bytes(b"signed")
                for path in (stage / "package").rglob("*"):
                    if path.is_file():
                        os.utime(path, (mtime, mtime))
                output = Path(temporary) / name / "out.tgz"
                pilot.repack(members, stage, ["a.txt"], output, expected_count=1)
                outputs.append(output.read_bytes())
            self.assertEqual(sha(outputs[0]), sha(outputs[1]))
            self.assertEqual(outputs[0][4:8], b"\0\0\0\0")
            self.assertEqual(outputs[0][3] & 0x08, 0, "gzip FNAME flag must be clear")
            with tarfile.open(fileobj=io.BytesIO(outputs[0]), mode="r:gz") as archive:
                for member in archive.getmembers():
                    self.assertEqual((member.mtime, member.uid, member.gid, member.uname, member.gname), (0, 0, 0, "", ""))
                    self.assertEqual(member.pax_headers, {})


class StandardRepackTests(unittest.TestCase):
    def test_repack_accepts_the_store_signature_and_preserves_other_package_files(self):
        scripts = Path(__file__).resolve().parent
        baseline = json.loads(subprocess.check_output([
            "node", "-e", "console.log(JSON.stringify(require(process.argv[1]).OWNED))",
            str(scripts / "windows-signing-targets.cjs"),
        ]))
        connector = "src/windows-material/store-connector.ps1"
        manifest = "package/src/capabilities/qualified-capabilities.json"
        archive_name = "tokentimer-agent-1.2.3.tgz"
        for store_qualified in (False, True):
            with self.subTest(store_qualified=store_qualified), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                targets = [*baseline, connector] if store_qualified else baseline
                qualified = ["windows-material-store-only-v1"] if store_qualified else []
                settings = json.dumps({"qualified": qualified}).encode()
                contents = [(f"package/{target}", b"unsigned", tarfile.REGTYPE) for target in targets]
                contents += [
                    ("package/package.json", b'{"name":"@tokentimer/agent","private":true,"version":"1.2.3"}',
                     tarfile.REGTYPE),
                    (manifest, settings, tarfile.REGTYPE),
                ]
                unsigned = root / archive_name
                archive = make_archive(contents)
                unsigned.write_bytes(archive)
                stage = root / "stage"
                command = [sys.executable, str(scripts / "windows-agent-release-archive.py")]
                args = ["--archive", str(unsigned), "--sha256", sha(archive),
                        "--version", "1.2.3", "--stage", str(stage)]
                subprocess.run([*command, "extract", *args], check=True, capture_output=True)
                for target in targets:
                    (stage / "package" / target).write_bytes(b"signed")

                signed = root / "signed"
                signed.mkdir()
                output = signed / archive_name
                result = subprocess.run([*command, "repack", *args, "--output", str(output), "--inventory-commit", "a" * 40],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                digest = sha(output.read_bytes())
                with tarfile.open(output, "r:gz") as candidate:
                    files = [{"path": name, "sha256": sha(data), "size": len(data)} for name, data in
                             sorted((entry.name, candidate.extractfile(entry).read()) for entry in candidate)]
                self.assertEqual(json.loads((signed / "tokentimer-agent-1.2.3.inventory.json").read_text("ascii")), {
                    "schemaVersion": 1, "sourceCommit": "a" * 40, "version": "1.2.3", "architecture": "generic",
                    "archive": {"name": archive_name, "sha256": digest}, "files": files,
                })
                handoff = '''const { assertInventory } = require(process.argv[1]);
                    const { sha256File: sha } = require(process.argv[2]);
                    const [directory, archive, sourceSha] = process.argv.slice(3);
                    const name = archive.replace(".tgz", ".inventory.json");
                    const entry = file => ({ name: file, sha256: sha(`${directory}/${file}`) });
                    const publisherSha256 = "b".repeat(64);
                    assertInventory(directory, { inventory: entry(name), inventorySignature: entry(`${name}.p7`),
                        inventoryPublisherSha256: publisherSha256, files: [{ publisherSha256 }] },
                        { archive, archiveSha256: sha(`${directory}/${archive}`), sourceSha, version: "1.2.3" });'''
                (signed / "tokentimer-agent-1.2.3.inventory.json.p7").write_bytes(b"signature")
                accepted = subprocess.run(["node", "-e", handoff, str(scripts / "check-agent-signing-handoff.cjs"),
                                           str(scripts.parent / "packages/agent/scripts/pack-release.js"),
                                           str(signed), archive_name, "a" * 40], capture_output=True, text=True)
                self.assertEqual(accepted.returncode, 0, accepted.stderr)
                plain = root / "plain"
                plain.mkdir()
                subprocess.run([*command, "repack", *args, "--output", str(plain / archive_name)], check=True, capture_output=True)
                self.assertEqual(sorted(file.name for file in plain.iterdir()), [archive_name, archive_name + ".sha256"])
                self.assertEqual(result.stdout.strip(), digest)
                self.assertEqual(output.with_name(archive_name + ".sha256").read_text("ascii"),
                                 f"{digest}  {archive_name}\n")
                with tarfile.open(output, "r:gz") as candidate:
                    for target in targets:
                        self.assertEqual(candidate.extractfile(f"package/{target}").read(), b"signed")
                    self.assertEqual(candidate.extractfile(manifest).read(), settings)

                tampered = root / "tampered"
                tampered.mkdir()
                (stage / manifest).write_bytes(settings + b"\n")
                refused = subprocess.run([*command, "repack", *args, "--output", str(tampered / archive_name)],
                                         capture_output=True, text=True)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(f"Unexpected signing delta for {manifest}", refused.stderr)


    def test_amd64_bundle_requires_the_bundled_flag_and_the_pinned_runtime(self):
        scripts = Path(__file__).resolve().parent
        command = [sys.executable, str(scripts / "windows-agent-release-archive.py")]
        runtime = "package/runtime/amd64/node.exe"
        for package, runtime_bytes, reason in (
            (b'{"name":"@tokentimer/agent","private":true,"version":"1.2.3"}', b"not node", "windowsBundledRuntime"),
            (b'{"name":"@tokentimer/agent","private":true,"version":"1.2.3","windowsBundledRuntime":true}', b"not node", "pinned digest"),
        ):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                archive_name = "tokentimer-agent-1.2.3-windows-amd64.tgz"
                archive = root / archive_name
                contents = [("package/package.json", package, tarfile.REGTYPE), (runtime, runtime_bytes, tarfile.REGTYPE)]
                data = make_archive(contents)
                archive.write_bytes(data)
                args = ["--archive", str(archive), "--sha256", sha(data), "--version", "1.2.3",
                        "--architecture", "amd64", "--stage", str(root / "stage")]
                result = subprocess.run([*command, "extract", *args], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("windowsBundledRuntime" if reason == "windowsBundledRuntime" else "pinned digest", result.stderr)


if __name__ == '__main__':
    unittest.main()
