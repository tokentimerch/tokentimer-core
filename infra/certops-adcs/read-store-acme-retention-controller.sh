#!/usr/bin/env bash
set -euo pipefail
[[ "$#" -eq 2 && "$1" == binding=* && "$2" == nonce=* ]]
python3 - "${1#*=}" "${2#*=}" <<'PY'
import base64
import hashlib
import json
import re
import stat
import subprocess
import sys
import time
from pathlib import Path


def require(valid):
    if not valid:
        raise ValueError("Original scoped ACME controller custody role required")


def local_file(path, limit, private=True):
    path = Path(path)
    info = path.lstat()
    require(path.resolve() == path and stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
            info.st_nlink == 1 and 0 < info.st_size <= limit and
            (not private or stat.S_IMODE(info.st_mode) == 0o600))
    return path


def metadata(field):
    return subprocess.check_output([
        "curl", "--noproxy", "*", "-fsS", "--max-time", "5", "-H", "Metadata:true",
        "http://169.254.169.254/metadata/instance/compute/" + field + "?api-version=2021-02-01&format=text",
    ], stderr=subprocess.DEVNULL, text=True).strip()


try:
    encoded, nonce = sys.argv[1:]
    require(0 < len(encoded) <= 4096 and re.fullmatch("[a-f0-9]{64}", nonce))
    binding = json.loads(base64.b64decode(encoded, validate=True))
    now = time.time_ns() // 1_000_000
    require(binding["scope"] == "certops-acme-retention-binding-v1" and
            binding["createdUnixMs"] <= now < binding["expiresUnixMs"])
    expected = (f"/subscriptions/{binding['subscriptionId']}/resourceGroups/{binding['resourceGroup']}"
                "/providers/Microsoft.Compute/virtualMachines/control-plane")
    resource_id, vm_id = metadata("resourceId"), metadata("vmId")
    require(resource_id.lower() == expected.lower() and vm_id == binding["controllerVmId"])
    root = Path("/etc/ttqualification/store-calibration")
    info = root.lstat()
    require(root.resolve() == root and stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700)
    config = json.loads(local_file(root / "controller.json", 16384).read_bytes())
    require(config["binding"] == binding)
    addresses = subprocess.check_output(["ip", "-4", "-o", "addr", "show"], text=True, stderr=subprocess.DEVNULL, timeout=5)
    require(re.search(r"\binet 10\.64\.0\.6/", addresses))
    cert = local_file("/etc/ttqualification/api.pem", 16384, private=False)
    signer = local_file(root / "custody-ed25519.pem", 4096)
    leaf = subprocess.check_output(["openssl", "x509", "-in", cert, "-outform", "DER"], stderr=subprocess.DEVNULL, timeout=5)
    public = subprocess.check_output(["openssl", "pkey", "-in", signer, "-pubout"],
                                    input=b"", stderr=subprocess.DEVNULL, timeout=5)
    public_der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"],
                                         input=public, stderr=subprocess.DEVNULL, timeout=5)
    now = time.time_ns() // 1_000_000
    require(now < binding["expiresUnixMs"])
    record = {"scope": "certops-acme-retention-peer-readback-v1", "resourceId": resource_id, "vmId": vm_id,
              "nonce": nonce, "observedUnixMs": now, "requestSha256": binding["requestSha256"],
              "origin": "https://10.64.0.6:3444", "serverLeafSha256": hashlib.sha256(leaf).hexdigest(),
              "signerSpkiSha256": hashlib.sha256(public_der).hexdigest(), "signerPublicKey": public.decode("ascii")}
    print("CERTOPS_ACME_RETENTION_PEER=" + base64.b64encode(json.dumps(record, separators=(",", ":")).encode()).decode())
except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
    sys.exit("Original scoped ACME controller custody role could not be read")
PY
