# Certificate lifecycle qualification

Use the test and harness comments for scenario-specific setup, commands, independent assertions and cleanup. This guide contains the shared workflow and evidence rules. The machine-readable [suite inventory, scenario catalog and release matrix](qualification-suites.json) define the actual obligations; runnable source alone is not successful execution.

## Start and select workflows

Use Node 24 and the locked pnpm version from `package.json`. Begin with these read-only checks:

```sh
pnpm test:certops:qualification
pnpm check:certops:catalog
node scripts/certops-qualification-start.js
node scripts/certops-qualification-start.js --profiles
```

The starting planner prints reviewed dispatch commands; it never launches workflows, configures credentials or provisions infrastructure. Its sequence is an initial smoke pass. Qualification workflows require trusted `main`; do not bypass those guards with a PR ref. Record the actual candidate SHA and run attempt, and repeat affected qualification after source changes.

The standard `certops-qualification.yml` lanes are `tooling`, `stack` and `windows`; `all` selects those three lanes. Separate native, browser, DNS, Kubernetes and domain workflows have explicit dispatch inputs. GitHub requires entrypoint YAML directly in `.github/workflows`; their `CertOps / ` display names group them in Actions. Detailed selection policy lives beside [the selector](../../../scripts/certops-ci-selection.js).

Ordinary hosted Windows/Linux, API/PostgreSQL, browser, local ACME/DNS and kind runs need no Azure domain lab. They still need their documented tools and disposable fixtures. Live DNS qualification requires an explicitly authorized disposable zone and provider credentials. Published-package cases require complete candidate artifacts. Neither is implied by a local fixture pass.

### Windows package used by each workflow

| Workflow | Agent package |
| --- | --- |
| `certops-windows-e2e`, `-alive-grace`, `-failed-rollback`, `-installed-bind-failure`, `-stop-offline` | `windows_package`: `both` (default), `generic` or `bundled` |
| `certops-enterprise-adcs-qualification` | `windows_package`: `generic` (default) or `bundled` |
| `certops-windows-fixed-root`, `certops-windows-published-baseline`, `certops-windows-arm64-agent`, `windows-agent-release-signing` | Generic only |
| `ci` with `native_windows_bundle` | Bundled: install, restart, repair and uninstall |
| `windows-agent-bundled-acme-iis` | Bundled: unsigned by default, signed with an identity from `main` |
| `windows-agent-bundled-qualification` | Bundled and signed |

The generic package uses the Node.js installed on the server. The bundled package includes its own. Artifacts of the bundled package end in `-bundled`, and release collection ignores their reports. These reports list the scenarios that this package does not support, such as the upgrade from v0.21.1, as not applicable. An unsigned package never qualifies a release.

## Find the owning source

- [API suite runner](../../../scripts/certops-api-qualification.js): maps suites to the actual E2E tests and report settings. Each test describes its own prerequisites and assertions.
- [Supporting database runner](../../../scripts/certops-integration-qualification.js): exact named integration groups and bounded reporting.
- [Windows qualification sources](../../../packages/agent/scripts/host) and [E2E helpers](../../../tests/e2e/helpers): host fixtures, safety boundaries and cleanup.
- [Native and browser E2E tests](../../../tests/e2e): public API, installed agents, independent TLS and UI journeys.
- [Installed issuer revocation](../../../tests/e2e/issuer-revocation-installed.js): the Linux agent archive against a disposable ACME CA with signed OCSP and CRL status. Dispatch `ci.yml` with `native_issuer_revocation` and `expected_sha`.
- [Distribution guide](qualification/distribution/README.md): shared disposable lab operation; scenario details are beside its tests.
- [AD CS lab guide](../../../infra/certops-adcs/README.md): protected environment setup, ownership and independent TTL cleanup.
- [Release collector](../../../scripts/certops-release-qualification.js) and [skip mapper](../../../scripts/certops-skip-qualification.js): evidence validation and inventory maintenance.

## Disposable execution and cleanup

Use owned, isolated fixtures with unique resource identities. Global scheduler, maintenance and retention sweeps require an exclusive disposable stack. Never reuse production certificate stores, CA resources, DNS zones or service identities. Remove only proven owned resources, stop owned children before deleting their state, and independently verify cleanup even after test failure or cancellation. Successful assertions do not imply successful teardown. Never use global Docker cleanup.

Domain-backed AD CS is a separately opted-in scope. Follow the lab guide before authorizing preparation: protected environments, bounded OIDC permissions, native OS/language and service identity, ownership receipts, lease limits and authenticated janitors are required. Enable cleanup before preparation. Keep cleanup authorization, opt-in and janitors enabled until Azure independently confirms teardown; only then disable the opt-in. Disabling opt-in early also stops scheduled controllers, so use explicit ownership-aware manual cleanup if necessary. Long pending/TTL/retention/timer campaigns require deliberate selection and actual elapsed time. Do not shorten production deadlines, rewrite clocks or move machine-bound CNG keys to obtain a pass.

Conditional skips use `platform` or `prerequisite` and must name an executable owning CI job in the generated inventory. CI rejects missing ownership and obsolete missing-host tags; regenerate both inventories after reviewing a new condition. English, German and French bootstrap/locale-gate fixtures run on hosted Linux and Windows CI. Installed language qualification still requires the protected native AD CS workflow and matching official CAB assets.

## Evidence and release collection

Full E2E exercises the real API or browser, worker/database, execution plane, issuer and destination. Independently inspect public certificate bytes and trusted served TLS identity; a successful job receipt alone cannot prove convergence. Seeded SQL, injected command results and protocol fixtures retain their supporting classification. Source-mounted distribution labs remain experimental and cannot qualify a released native artifact.

Strict runs must fail on absent prerequisites, empty selection, missing reports, failed/skipped mandatory cases, stale source digests or failed cleanup. Reports identify the exact commit/artifact, actual environment and service identity, required scenario outcomes and cleanup. Do not upload keys, credentials, cookies, raw database dumps, private process logs or unbounded assertion payloads. Keep only approved sanitized evidence.

Collect one exact candidate with explicit successful run IDs using `certops-release-qualification.yml`, or inspect downloaded reports locally:

```sh
node scripts/certops-release-qualification.js <40-character-candidate-sha> <report.json> <report.jsonl> ...
```

Local reports cannot satisfy hosted release slots. Collection checks each downloaded artifact against GitHub’s SHA-256 metadata; an older artifact without a digest is rejected and must be regenerated. This checks download integrity, not an independent signature or final package qualification. Collection validates bounded artifacts and never starts host tests or enables a feature. `full` is the default profile. Explicit `standard-hosted`, `adcs` and `extended-adcs` profiles require every selected cell and expose every omitted slot with `fullMatrixQualified=false`. `standard-hosted` excludes domain campaigns but still includes live DNS and published-package obligations; it is not the credential-free smoke sequence. A complete committed matrix still reports `allFeaturesQualified=false` separately from catalog implementation status. Four-source Store calibration is not a profile and is not a committed matrix slot. Omitting it does not fail `scripts/certops-release-qualification.js` or `scripts/certops-release-collector.py`.

For the installed Linux upgrade from 0.22.0, select `baseline_tag=v0.22.0` in `certops-linux-published-upgrade.yml` on reviewed `main`. Supply the exact `candidate_sha`, the independent `candidate_archive_sha256` and the verified signing run's `candidate_signing_artifact` value. The workflow checks the immutable published predecessor and downloads the signed candidate by artifact ID. The default `v0.17.2` scenario remains available for historical compatibility checks. The receipts cover the installed agent service, credentials and replay state. Control-plane and edition database upgrades require their own rehearsals.

Downstream editions must qualify their actual composed candidate, Core pin, contracts and edition policy with their own source/provenance and cleanup evidence. Entitlement fixtures do not establish billing or license behavior; an older Core pin cannot qualify newer Core changes.

For composed-image protocol acceptance, call `runStagedAgentProtocol` from `scripts/staged-agent-protocol.cjs` with a loopback API, an owned fixture workspace, its session cookie/CSRF token, the edition and `disposable: true`. The caller creates and removes that fixture. Require all eight checks and cleanup to pass; the runner uses public bootstrap, signed claim and result routes, then retires its agent and revokes its bootstrap. This supporting protocol client does not qualify installed agents or certificate execution.

## Installed IIS renewal evidence for 0.22.0

The 0.22.0 manual qualification passed live ACME renewal on Core (`1ab96a4c`, Server 2025), Cloud, and Enterprise (Server 2022 for both). The signed AMD64 agent used non-exportable RSA 2048 keys. Independent TLS checks confirmed each replacement and an unchanged second SNI binding. The results apply to the tested compositions. [Signed agent build](https://github.com/tokentimerch/tokentimer-core/actions/runs/49647377084).

For 0.22.0, we used those manual results and paused the automated IIS workflow, which had [failed on both servers](https://github.com/tokentimerch/tokentimer-core/actions/runs/49842229654). The workflow now [passes on both servers](https://github.com/tokentimerch/tokentimer-core/actions/runs/51334366520) with both packages, including forced interruption and rollback. It relies on the agent fixes merged in [1150](https://github.com/tokentimerch/tokentimer-core/pull/1150), [1158](https://github.com/tokentimerch/tokentimer-core/pull/1158) and [1160](https://github.com/tokentimerch/tokentimer-core/pull/1160). That run used a test branch, unsigned packages and RSA 2048 keys, so it does not qualify a release.

Even a green run would cover only Server 2022 and 2025. GitHub retired its Server 2019 runner image on June 30, 2025, so full IIS platform coverage requires a separate Server 2019 lab. The existing [Server 2019 evidence](#store-only-evidence-for-0220) covers the Windows certificate store without IIS. [GitHub runner retirement](https://github.blog/changelog/2025-04-15-upcoming-breaking-changes-and-releases-for-github-actions/#windows-server-2019-is-closing-down).

## Windows Store capability evidence

<a id="windows-store-capability-evidence"></a>

On 2026-12-09, four isolated signed-package campaigns passed for `windows-store-only-adcs-v1`, `adcs-store-proof-only-v1`, `windows-store-only-acme-v1`, and `windows-store-iis-consumers-v1`. Those campaigns admit the four names into `packages/agent/src/capabilities/qualified-capabilities.json`. The checklist below is what each campaign had to show. Partial, simulated, or diagnostic runs stay diagnostic and do not replace a passed campaign.

For each capability, record:

- The exact product source commit and the signed media identities: archive, launcher, and Authenticode or SBOM receipt digests.
- The existing unit, integration, and authorization tests for that capability. They cover claim fencing, signature verification, and capability admission. They do not by themselves qualify a host.
- Actual Windows service execution of that signed agent.
- Real CA request or ACME order observations, including the preserved request or order identity. Reuse a successful observation on the same product version. Do not repeat it only because it was collected outside calibration.
- Protected-key and certificate identity readback. For proof-only, combine structural executor limits, targeted operation monitoring, negative tests, and independent native readbacks. Before/after equality alone is not an absence proof. A missing observation stays unknown.
- Durable controller state and recovery state. Where the capability owns them, include the issued-after-acceptance interruption and the committed-result replay after a lost acknowledgement. The normal recovery endpoint and the proof-only recovery endpoint keep distinct authorization.
- Targeted native observations the capability requires. IIS consumer renewal must show that only explicitly consented consumers change, including one non-consented witness, and that the served certificate matches a real TLS response. The exercised path must be the Store consumer, not only AD CS IIS enrollment.
- Verified cleanup of owned resources.

Multi-source calibration, including the four-source Security, ETW, SCM, and CNG relay and its 320 ms deadline, stays available through **CertOps / Run protected Store calibration**. It is not a mandatory prerequisite when this checklist is the recorded evidence. Universal operation observation, exhaustive ESE attestation, and extra governance review are outside this contract. Do not weaken runtime authorization, signature verification, claim fencing, or capability admission to satisfy the checklist.

The four names are in `qualified-capabilities.json`, and `qualified-capabilities.generated.js` is regenerated from that list. A generic archive keeps all four. A qualification profile build drops every Store capability and then appends only the requested profile. On Windows Server 2022, `certreq -q -machine -accept` accepts a two-certificate PEM when the intermediate is already in `LocalMachine\CA` and the root is in `LocalMachine\Root`. The same PEM fails with `CERT_E_CHAINING` (`0x800b010a`) when the intermediate is present only in the PEM. The agent still passes the ACME full chain through unchanged.

## ACME HTTP-01 on Linux

The **ACME HTTP-01 on an installed Linux agent** job in `ci.yml` is the evidence for `acme-http01-webroot-v1`. It installs the agent package on Ubuntu 24.04 with the real installer and systemd unit, then uses the API, Certbot 4.2.0, a Pebble test CA and nginx. It covers issuance without a DNS provider, the wildcard refusal, a missing challenge directory and its recovery, scheduled renewal after a restart, and an unchanged DNS-01 wildcard on the same agent. Restarting the service stands in for a host reboot. A public CA, other Linux distributions and acme.sh are not covered. [First passing run](https://github.com/tokentimerch/tokentimer-core/actions/runs/51102425039/job/157801369314)

## Store-only evidence for 0.22.0

The generic signed service ran with system Node.js and RSA 2048 on domain members without IIS. Both hosts used AMD64 and en-US. The machine keys remained non-exportable. The agent checks architecture, not the server version. The following results do not extend IIS consumer, ARM64 or bundled runtime coverage.

| Capability | Server 2019 (17763) | Server 2025 (26100) | Evidence |
|---|---|---|---|
| `windows-store-only-adcs-v1` | Passed, combined | Passed, combined | Each original agent recovered the same certificate after a lost result with a single CA request. The interruption before writing the receipt was tested locally with a simulated Store. It remains unobserved at that exact point on both hosts. |
| `adcs-store-proof-only-v1` | Passed | Passed | Read-only verification matched independent CA and Store observations and proved key possession. No reinstall or second request was observed. |
| `windows-store-only-acme-v1` | Passed, shared replay | Passed, shared replay | Each host continued one order after losing the issued-receipt acknowledgement. Final-result replay used the shared delivery path exercised by AD CS. |

Guided AD CS issuance and manual renewal matched the dashboard fingerprints. Guided ACME required chain repair and manual installation of the original leaf before continuation. Renewal succeeded. New manual jobs with acme.sh selected in [the corrected dialog](https://github.com/tokentimerch/tokentimer-core/pull/1070) completed without intervention. Renewal stayed off until enabled. Both pairs of lab environments were removed.

| Signed build | Archive SHA-256 | AMD64 launcher SHA-256 | Authenticode receipt SHA-256 |
|---|---|---|---|
| [Native f4cecc0e](https://github.com/tokentimerch/tokentimer-core/actions/runs/49504804391) | `a04189c036776ceb78a360d23cf94d9e8eee59a32daaa55fba5ae6aa79ac08dd` | `70c55df284e7efac6ef371752624f6d1cba753981910f89e3aeaee8ed63fab87` | `6cd6140988cc382761f4c174a48d1ee397ca9af5fa21e371b56bd2e8f1bfaddc` |
| [Guided e648cdc3](https://github.com/tokentimerch/tokentimer-core/actions/runs/49571585793) | `4014c643409a9509c4649db313bc138fb5b3612a6dd2ea8791816e872268bfc4` | `687e275b985addb114935d8a65df80ee681361f9123b97d0669572b5bd033007` | `3007f2fd0ffbebd5e15fba47242b6c90bba5087c98d164de8b666afa55021312` |

The [5f7901dd build](https://github.com/tokentimerch/tokentimer-core/actions/runs/49647377084) retained all 106 agent modules and vendor files. Only the Linux installer differed among the unsigned payload files. The native runs used the two packages listed above.

## Compatibility evidence at main cdf23e12 (Core 0.21.0 baseline)

This classification separates a native run, evidence inherited from an ancestor commit or an existing support statement, and a cell that has not been executed. A skipped lane on the current commit is unexecuted on that commit even when an ancestor passed. Matrix rows in `qualification-suites.json` are obligations, not execution receipts. `allFeaturesQualified` stays false.

| Surface | Windows Server 2019 | Windows Server 2022 | Windows Server 2025 | Linux |
|---|---|---|---|---|
| Generic agent with system Node.js | Inherited. Installation guide records 2019 en-US verification. Not re-run on cdf23e12. | Executed on cdf23e12 (generic signed archive `tokentimer-agent-0.21.0-rc.2.tgz`, run 48322516506) for AD CS Store, AD CS proof-only, and IIS consumer normal API/agent execution (ACME Store advertised). | Inherited. Installation guide records 2025 de-DE and fr-FR verification. 2025 en-US install is unexecuted in that statement. | Inherited for Ubuntu 22.04, 24.04, 26.04 and AlmaLinux 9 in the operations support statement. 26.04 has no release-matrix slot and no current runner: unexecuted as a qualification cell. |
| Publisher-signed bundled Windows package | Unexecuted for the final pair. An earlier pilot from 9c47d07b passed install and enrollment; that result is inherited and does not qualify the final media. | Same as 2019. | Same as 2019. | Not a Linux package. |
| Hosted `windows-host` discovery, CNG, and IIS | Unexecuted. No hosted Server 2019 runner. | Executed on cdf23e12: host qualification run 48314441993 (`windows (windows-2022)`) succeeded. | Executed on cdf23e12: host qualification run 48314441993 (`windows (windows-2025)`) succeeded. | Not applicable. |
| Enterprise AD CS domain lab (`enterprise-adcs-real`, `enterprise-adcs-hierarchy-real`, en-US, de-DE, fr-FR) | Unexecuted. The matrix requires the cells. The last successful lab is run 42613331473 on 2026-11-09 at f1c138b9, and the workflow default image is Server 2022 en-US. Dispatch inputs were not re-read, so that success is not 2019 evidence. Run 48197727053 on 2026-12-09 failed. | Unexecuted on cdf23e12. The November success is inherited only as a default-image candidate, not as a confirmed current-main receipt. | Unexecuted. No successful 2025 lab was identified. | AD CS enrollment over DCOM is not a Linux path. |
| Server 2022 domain cells with no 2019 or 2025 slot: browser enrollment, uncertain abandon, elapsed pending, issuer reassignment, 24-hour retention, default TTL, installed retention timer, installed bind-failure rollback | Unexecuted. No slot. | Unexecuted on cdf23e12. The slots exist. | Unexecuted. No slot, except where a separate 2025 installed-agent slot already exists in the matrix. | Not applicable. |
| Four Windows Store capabilities | Unexecuted. No Server 2019 campaign was run for these four capabilities. | Passed on 2026-12-09 in four isolated signed-package campaigns, one each for AD CS Store issuance and recovery, proof-only verification, ACME Store installation, and IIS consumer renewal. ACME Store installation used the qualification-profile package in the native campaign. AD CS Store, proof-only, and IIS consumers were re-verified on the generic signed RC.2 package from cdf23e12 (run 48322516506). The later generic signed 0.21.0 guided evidence is recorded below. Failed calibration runs the same day stay diagnostic and are not this checklist. | Unexecuted. No Server 2025 campaign was run for these four capabilities. | Unexecuted. These capabilities are Windows AMD64 only. |
| Control-plane CI on cdf23e12, run 48314441908 | Unexecuted. CI has no Server 2019 runner. | Executed: CertOps tooling on windows-2022. That job is the tooling inventory, not `windows-host` and not the domain lab. Windows IIS material was skipped: unexecuted. | Executed: CertOps tooling on windows-2025. Windows IIS material and native observed revocation were skipped: unexecuted. | Executed: ubuntu-24.04 CertOps tooling, backend, worker, Compose, Helm, and Docker Build & Security Scan. Vault KV v2 1.21.0 and OpenBao KV v2 2.3.2 and 2.4.1 material jobs succeeded in CI. Those jobs do not fill installed-agent qualification slots. |
| Ubuntu 22.04 systemd, filesystem, nginx, Apache, HAProxy slots | Not applicable. | Not applicable. | Not applicable. | Matrix obligations. Last listed nginx qualification success is run 43422278700 on 2026-11-13 at fe5962cc. The selected image was not confirmed here, so 22.04 execution on the current commit is unexecuted. |
| Ubuntu 24.04 native agent, trust, browser, and vault or OpenBao slots | Not applicable. | Not applicable. | Not applicable. | Executed on cdf23e12: host qualification run 48314441993 (`agent-stack`, `tooling`, `selection`) succeeded. |
| Ubuntu 26.04 | Not applicable. | Not applicable. | Not applicable. | Unexecuted as a qualification cell. The installer trust-store grant documents 26.04; that statement is inherited support, not a native qualification receipt. |
| AlmaLinux 9 and Debian | Not applicable. | Not applicable. | Not applicable. | AlmaLinux 9 trust behavior is inherited from the product documentation. The AlmaLinux 9.6 container workflow has no listed run, so that cell is unexecuted. Debian has no separate matrix cell. Debian trust-revoke behavior is inherited only where it shares `update-ca-certificates` with Ubuntu. |
| Alpine 3.23 agent ACME slots | Not applicable. | Not applicable. | Not applicable. | Unexecuted in listed workflow history. Image package pins are not agent qualification. |

## Guided onboarding evidence for 0.21.0

The setup guide keeps three kinds of evidence apart. Each row below says which one it is, and none of them stands in for another.

| Kind | Windows Store setups | Status |
|---|---|---|
| 1. Existing guided-path evidence | The IIS-oriented Windows AD CS and ACME guides, run end to end in earlier releases. | Recorded before 0.21.0. It does not cover the Windows Certificate Store only destination. |
| 2. Native product qualification | The four Windows Store capabilities on Windows Server 2022 AMD64 (see the section above). | Passed on 2026-12-09. The 0.21.0 runs did not include Server 2019, Server 2025, ARM64 or Linux. See [0.22.0 results](#store-only-evidence-for-0220). |
| 3. Store-only guided paths | AD CS and ACME issuance in a private Windows Server 2022 AMD64 lab using the generic signed 0.21.0 agent. | Both guides issued to the Windows Certificate Store with IIS absent. The walkthroughs verified the running Windows service, protected private keys and matching dashboard fingerprints. [Core #1016](https://github.com/tokentimerch/tokentimer-core/pull/1016) |
| Separate IIS consent variant | IIS listener address in consent. | Covered by unit and component tests. End-to-end host coverage is pending. |

The [guided setup register](../../../apps/dashboard/src/components/onboarding/guidedSetupStatus.js) distinguishes the Server 2022 walkthroughs from the 2019 and 2025 runs. The dashboard includes AD CS installation recovery actions. The native capability checklist tracks recovery and replay coverage separately.
