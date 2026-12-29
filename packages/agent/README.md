# @tokentimer/agent

TokenTimer CertOps Agent: the outbound-only execution-plane process that holds
private keys on the host, talks to the TokenTimer control plane, and deploys
certificates.

Package version tracks the TokenTimer Core release line; see `package.json` for the checkout version. Use the version of the tarball you downloaded when following the commands below. For a complete operator installation guide, see [Linux agent installation](https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install) or [Windows agent installation](https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install-windows).

**Windows with bundled Node.js:** the amd64 candidate supports new installation, repair and uninstall, and is not published yet, pending Microsoft publisher-signing verification and acceptance of the exact signed package. See the [Core Windows installation guide](../../docs/certops/agent/install-windows.md) for current prerequisites and acceptance status.

## Distribution model

**Decision: private package, tarball installer only (not published to the public npm registry).**

| Channel | Status |
| --- | --- |
| Public npm (`npm publish`) | **Not used.** `private: true` remains set. |
| Private/registry npm | Not configured in this repo yet. |
| Release tarball + `install-agent.sh` | **Supported distribution path.** |

Build a verifiable artifact from `packages/agent`:

```sh
pnpm --filter @tokentimer/agent pack:release
# writes dist/tokentimer-agent-<version>.tgz
# and dist/tokentimer-agent-<version>.tgz.sha256
```

The canonical pack command requires Go and freshly cross-compiles the Windows
service-host, chain/store-query, and AD CS CMC helpers, plus the Windows/Linux
revocation helpers, for amd64 and arm64 before creating the archive. A failed
or wrong-architecture helper build stops packaging. The cross-platform tarball
contains the architecture-named executables
under `bin/`; development `reference/adcs-chain/dist` binaries and other stale
`bin/*.exe` files are not distribution inputs. Windows selects the exact runtime
architecture; ARM64 never falls back to the amd64 helper. These are unsigned
source-build artifacts, not proof of hosted Windows execution.

For development from this source checkout, build only the chain helper with
`pnpm --filter @tokentimer/agent build:windows-chain-helper`. Build scripts and Go
sources are development inputs; installed archives already contain the helpers.

Operators verify integrity before install:

```sh
VERSION=RELEASE_VERSION   # replace with the downloaded release version
WORKSPACE_ID=YOUR_WORKSPACE_ID
sha256sum -c "tokentimer-agent-$VERSION.tgz.sha256"
tar -xzf "tokentimer-agent-$VERSION.tgz"
cd package
sudo bash ./scripts/install-agent.sh --api-url https://cp.example.com --workspace-id "$WORKSPACE_ID" \
  --write-path /etc/letsencrypt --reload-service nginx
```

### Signing and software inventory

On Windows, [verify the package](../../docs/certops/agent/windows/verify-archive.md) before installation. Use the signature receipt for your version. Where provided, check the signer of `verify-agent.ps1` and run it with the matching archive, checksum and signed inventory. A checksum alone cannot identify the publisher.

The experimental `scripts/agent-sbom-enrich.py` binds executable digests and
the Node license to a scanned Windows archive and the pinned upstream runtime.
Supply the archive digest from an independently trusted source. This tool is
not part of release publishing and does not authenticate the scanner, validate
the full schema, or prove transitive dependency coverage; maintainers must
verify those separately before using its output.

On an isolated, unprivileged Linux build runner without network access,
`scripts/agent-sbom-generate.py`
can scan, enrich and schema-validate a candidate with independently pinned
scanner and validator executables. It trusts processes with the same user ID;
it does not enforce network isolation, sign the result or establish transitive
dependency completeness.

## Upgrade / rollback

Upgrade (preserves `/opt/tokentimer-agent/state`):

1. Verify the new tarball checksum.
2. Extract and run `sudo bash ./scripts/install-agent.sh ...` with the same
   `--api-url` / `--workspace-id` / `--write-path` / `--reload-service` values.
3. The installer stages into `app.staging.$$`, swaps atomically, then restarts
   the systemd unit so the new tree is actually loaded. Credentials and keys in
   `state/` are left untouched.

Rollback:

1. Keep the previous tarball + `.sha256` from the last known-good release.
2. Before rolling back to a version older than 0.24.0, remove any custom
   memory limit. Re-run the current installer with your original options and
   `--memory-max default`. Otherwise the old service keeps the limit and may
   restart the whole agent if a child process exceeds it.
3. Reinstall from the previous tarball with the same options. Omit
   `--memory-max` on versions older than 0.24.0.
4. If the new unit misbehaves before you can reinstall, `systemctl stop
   tokentimer-agent` and restore the previous app tree only if you retained a
   backup; the installer itself removes `app.previous.$$` after a successful
   swap, so retain release tarballs as the rollback source of truth.

Uninstall (keeps state for forensic recovery):

```sh
sudo bash ./scripts/install-agent.sh --uninstall
# then, only when intentional:
# sudo rm -rf /opt/tokentimer-agent && sudo userdel tokentimer-agent
```

## Development

```sh
pnpm --filter @tokentimer/agent test
pnpm --filter @tokentimer/agent lint
pnpm --filter @tokentimer/agent build   # check-shipped-sources
pnpm --filter @tokentimer/agent sync-vendor
```

Vendored helpers under `vendor/` keep the installed tree self-contained; see
`vendor/README.md`.
