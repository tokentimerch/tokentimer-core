# Maintainer documentation

Repository maintenance workflows and their metadata live here, separate
from end-user installation, configuration and operations documentation.

- [Roadmap maintenance](roadmap.md) and [outcome index](roadmap-outcomes.json):
  scope, status and release reconciliation.
- Engineering references: [auto-sync internals](AUTO_SYNC_INTERNALS.md),
  [distribution UI implementation](certops/unified-distribution-ui.md) and
  [UX review](certops/distribution-ux-review.md), [CLM domain context](certops/CONTEXT.md)
  and [agent protocol](certops/agent/protocol.md).
- Qualification: [shared execution policy](certops/e2e-qualification.md), [AD CS](certops/qualification/adcs/README.md) and
  [certificate distribution](certops/qualification/distribution/README.md),
  [suite catalog](certops/qualification-suites.json) and
  [generated skip inventory](certops/skip-inventory.generated.md).
- [Dashboard accessibility gate](accessibility-gate.md): scenarios, known
  defects and how to read a failure.
- [Core release runbook](release/README.md) for candidate CI, Windows signature
  verification, publication and recovery.
- [Core source upgrade qualification](core-upgrade-qualification.md) for the
  published-source rehearsal, logical restore and evidence verifier.
- Historical release records: [preparation](release/0.18.0-release-preparation.md),
  [change ledger](release/0.18.0-core-change-ledger.md),
  [remediation](release/0.18.0-remediation.md) and
  [evidence](release/evidence/0.18.0/README.md).
- [Product media capture and verification](MEDIA.md).

See [CONTRIBUTING.md](../../CONTRIBUTING.md) for contribution and pre-merge
guidance, [DEVELOPMENT.md](../../DEVELOPMENT.md) for local development, and
`docs/` for operator guides. Architecture decisions retain their established
`docs/adr/` location.

## External build inputs

Resolve the desired Subfinder release to its full upstream commit SHA. Update
both API Dockerfiles in `apps/api` and `deploy/compose/Dockerfile.api`, keep
the Go dependency overrides, and rebuild the images. Update the ACME
qualification fixtures together when changing the pinned `acme.sh` commit.
The manual performance workflow installs Artillery from its own lockfile.
Run `pnpm --dir tests/performance add --save-dev --save-exact artillery@<version>`
and commit the updated lockfile.

When updating an executable archive in a workflow, verify the upstream release
and update the download URL and expected checksum together. The build input
search covered workflows, Dockerfiles, and their setup scripts. Helm, Grype,
Actionlint, OpenBao, and signing toolchain archives use checked-in or signed
checksums. Go modules use the Go checksum database. Distro packages use signed
repositories, and candidate CI scans the assembled runtime images. Certbot runs
at a fixed version in an isolated qualification environment.
