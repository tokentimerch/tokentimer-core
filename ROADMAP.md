# TokenTimer Core -- Roadmap

Last reviewed: 2026-12-21 (main b37cf7bfd, Core 0.23.0 candidate).

This page is the repository milestone index: what Core takes next, what must
land before v1.0.0 so that release is a stable product, what ships in 0.x
without gating v1.0.0, and what v1.0.0 itself changes for compatibility. Public feature cards and voting
live on the [public feature roadmap](https://tokentimer.featurebase.app/en/roadmap).
Release history lives in [CHANGELOG.md](CHANGELOG.md). Owners, acceptance
criteria, and evidence live in the linked GitHub issues.

**Before v1.0.0** is 0.x work asked by pilot operators; it is a prerequisite
for calling v1.0.0 stable, not a substitute for the RBAC contract below.
**v1.0.0** is the compatibility-stable major: explicit ownership plus
compatible upgrades.
Review this page in each release PR; move shipped outcomes into the
changelog.

Certificate Lifecycle Management (CLM) keeps zero control-plane private-key custody (CI-enforced) and does
not change the role model. Inventory, executor reporting, the Kubernetes
controller, agent renewal, signed dispatch, Windows/IIS execution, and
trust-anchor reconciliation have shipped. CLM 0.17.0 groups
certificates by fingerprint and separates lifecycle, management periods and
observed locations; see [CHANGELOG.md](CHANGELOG.md)
and `docs/adr/`. Remaining Core CLM release gates are listed under Before
v1.0.0; additional capabilities below follow their own schedules.
Airgap operator packages, proxy-agents, appliance connectors, and
compliance reporting are not deliverables of this repository.

---

## Before v1.0.0 -- operator-stable product

These are the remaining pilot asks. They ship in 0.x. v1.0.0 is not
called stable while they are open.

- **CLM destination extensions**
  ([#248](https://github.com/tokentimerch/tokentimer-core/issues/248)).
  Qualify shared Windows/IIS deployment, independent Linux staging and
  exact-version Vault/OpenBao cleanup for production.
  See the [distribution guide](docs/certops/distribution-lifecycle.md) for the
  supported Vault/OpenBao and Azure Key Vault Linux rollout scope.
- **CLM issuer connectors and revocation jobs**
  ([#246](https://github.com/tokentimerch/tokentimer-core/issues/246)).
  Core ACME, step-ca, and webhook issuers must reuse the
  [shared outbound policy](docs/CONFIGURATION.md). CA-backed revoke,
  replace-compromised, decommission, and verify-revocation. Encrypted
  issuer credentials fail closed if the key is missing.
  The first increment validates ACME directories through the issuer API.
  The [accepted ACME revocation design](docs/adr/0018-certops-acme-ca-revocation.md)
  covers Linux agents. The next increment binds a signed revocation request
  to the original Certbot issuance, records the CA submission and confirms it
  with OCSP/CRL evidence. The capability awaits packaged-agent qualification.
  Step-ca and webhook connectors remain open.
- **Operational diagnostics**
  ([#232](https://github.com/tokentimerch/tokentimer-core/issues/232)).
  Correlate provider scan and import requests with the Run ID and show recovery
  guidance for failed and partial runs. Extend correlation and recovery
  guidance to additional worker paths.

  Bulk alert requeue correlation is included in the 0.22.0 candidate
  ([#913](https://github.com/tokentimerch/tokentimer-core/pull/913)).

---

## v1.0.0 -- RBAC and role model cleanup

Target release for breaking or structural authorization changes
deferred from 0.x, after the Before v1.0.0 product work above. See
[docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) (system admin vs
workspace owner). Completion is a safe, explicit ownership contract plus
compatible upgrades. It is not a coverage percentage, a TypeScript
rewrite, or internationalization.

Per-user personal default already exists. v1.0.0 adds a separate
**installation-default** marker. Do not conflate the two.

- **Multiple workspace owners** with a transactional final-owner
  invariant
  ([#239](https://github.com/tokentimerch/tokentimer-core/issues/239)).
- **Explicit installation-default workspace marker**
  ([#240](https://github.com/tokentimerch/tokentimer-core/issues/240)).
- **Remove implicit creator-based authorization** after memberships are
  backfilled
  ([#241](https://github.com/tokentimerch/tokentimer-core/issues/241)).
- **Align alert, usage, audit, transfer, and digest attribution**
  ([#242](https://github.com/tokentimerch/tokentimer-core/issues/242)).
- **Publish a permission matrix** and update OpenAPI, UI terminology,
  and auth docs together
  ([#243](https://github.com/tokentimerch/tokentimer-core/issues/243)).
- **Prove fresh install and supported 0.x upgrades**, including recovery
  limits and overlay consumers
  ([#244](https://github.com/tokentimerch/tokentimer-core/issues/244)).

---

## Later -- evaluate against a concrete need

These themes make queued requests and follow-ons discoverable. Inclusion
does not promise a version or add a v1.0.0 gate.

- **MCP operator follow-ons**: inventory deletion, provider-side actions,
  and workspace-manager invitations require separate scope and edition
  decisions. See the [shipped Core interface](packages/mcp/README.md).
- **Incident response and escalation**
  ([#503](https://github.com/tokentimerch/tokentimer-core/issues/503)).
  Core 0.19.0 shipped PagerDuty expiration incident correlation and audited
  acknowledgement and resolution. Core 0.20.0 added distribution verification
  incidents and recovery. Owner and backup routing, acknowledgement escalation,
  delivery fallback and broader ticketing remain open.
  [Core 0.19.0](https://github.com/tokentimerch/tokentimer-core/releases/tag/v0.19.0)
  and [Core 0.20.0](https://github.com/tokentimerch/tokentimer-core/releases/tag/v0.20.0).
- **Windows service certificates beyond IIS**
  ([#504](https://github.com/tokentimerch/tokentimer-core/issues/504)):
  service discovery, typed connectors, controlled activation and fleet
  operations build on shipped Windows/IIS and AD CS support.
  Core 0.21.0 qualifies `windows-store-only-adcs-v1`, `adcs-store-proof-only-v1`,
  `windows-store-only-acme-v1`, and `windows-store-iis-consumers-v1` on
  Windows Server 2022 AMD64. The [0.22.0 Store-only checks](.github/maintainers/certops/e2e-qualification.md#store-only-evidence-for-0220)
  extend the first three to Server 2019 and 2025 AMD64 (en-US, RSA 2048).
  AD CS recovery combines native observations with a local interruption test.
  IIS consumer renewal on these versions and ARM64 remain separate work.
  Shared certificate distribution can import into the Windows machine store
  with installation verification and an explicit service-account ACL.
  Service use verification and other service connectors remain separate work.
- **Windows agent with a bundled runtime**
  ([#542](https://github.com/tokentimerch/tokentimer-core/issues/542)):
  qualify fresh amd64 installation first, using the exact publisher-signed
  package. Existing-agent upgrades, rollback and ARM64 remain follow-up work.
  The generic archive uses system Node.js. Its signature receipt, signed
  inventory and signed verification script are part of
  [release signatures and SBOM](https://github.com/tokentimerch/tokentimer-core/issues/537).
- **Workspace readiness and actionable recovery**
  ([#505](https://github.com/tokentimerch/tokentimer-core/issues/505)):
  persistent readiness, safe diagnostics, verified recipes and contributor
  setup extend completed wizards; coordinate error reporting with #232.
- **Discovery and provider expansion**
  ([#506](https://github.com/tokentimerch/tokentimer-core/issues/506)):
  Bitbucket, registrar discovery and additional secret inventories need
  explicit provider and edition scope.
- **Telegram notifications**
  ([#507](https://github.com/tokentimerch/tokentimer-core/issues/507)):
  reuse recipient routing and delivery controls with documented transport.
- **API-triggered token renewal**
  ([#508](https://github.com/tokentimerch/tokentimer-core/issues/508)) and
  [CI/CD templates](https://github.com/tokentimerch/tokentimer-core/issues/308):
  provider credential rotation is separate from auto-sync inventory refresh
  and certificate renewal.
- **Certificate operator controls and recovery**:
  [native alerts #360](https://github.com/tokentimerch/tokentimer-core/issues/360),
  [cancellation #344](https://github.com/tokentimerch/tokentimer-core/issues/344),
  [manual evidence #341](https://github.com/tokentimerch/tokentimer-core/issues/341)
  and [restore decommissioned identities #410](https://github.com/tokentimerch/tokentimer-core/issues/410).
  Re-adding a checker can reuse an unambiguous retired record. An authorized
  operator can restore a decommissioned identity with an audit reason, then
  start management again through normal admission.
  The 0.23.0 candidate also shows renewal-failure alert requests and recorded
  delivery outcomes in the job timeline; exact-release qualification remains pending.
  Core cancellation covers eligible agent jobs and requires reconciliation
  when real host effects are uncertain. Jobs with dedicated enrollment or
  distribution lifecycle controls stay on those paths. Controller, external
  executor and consuming-edition adoption remain follow-on work.
- **Release provenance**
  ([#300](https://github.com/tokentimerch/tokentimer-core/issues/300)).
  Require release-branch ancestry and successful push CI for the exact tag
  commit before publication. Verify the gate in a prerelease run.

Performance tests with regression budgets
([#235](https://github.com/tokentimerch/tokentimer-core/issues/235));
targeted dashboard and test maintainability
([#238](https://github.com/tokentimerch/tokentimer-core/issues/238)).
TanStack Query v5; incremental type checking on changed security-critical
services and the shared config package; internationalization; an API v2
compatibility policy before any v2 paths. CLM follow-ons such as CT
log discovery and orphaned-certificate detection need a scoped issue and
a concrete operator need before they are scheduled.
