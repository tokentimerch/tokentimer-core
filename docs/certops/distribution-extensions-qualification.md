# Distribution extension qualification

OpenBao KV v2 and Azure Key Vault Secrets publication and Linux deployment are supported. Shared Windows/IIS material deployment, independent Linux staging and exact-version Vault/OpenBao cleanup require separate capability qualification. Configuration alone cannot enable a capability absent from the compiled agent manifest.

Use the [certificate lifecycle qualification guide](../../.github/maintainers/certops/e2e-qualification.md) for trusted-main workflows, exact-artifact evidence and independent acceptance. Run all tests only on disposable, explicitly owned resources; remove only those resources and verify teardown.

## Provider tests

The material provider compatibility test is tests/e2e/material-providers-real.test.js. Configure TT_REAL_KV, TT_REAL_KV_PROVIDER, TT_REAL_KV_ADDRESS and TT_REAL_KV_TOKEN for a disposable Vault or OpenBao instance. Azure testing uses TT_REAL_AZURE and TT_REAL_AZURE_CONFIG with a dedicated vault and protected local configuration. Local provider tests are supporting evidence; use the [Azure qualification runbook](azure-keyvault-ci-qualification.md) for the protected real-provider campaign.

## Windows tests

To prepare an Authenticode-signed test package, dispatch **Sign and verify the Windows agent release** on the reviewed Core main commit with `package_profile=windows-material-iis-qualification`. Use the verified `agent-signed-iis-qualification-attempt-*` artifact, its Authenticode receipt and `windows-iis-qualification.json`. Bind the installed package to the recorded archive SHA-256. The normal release consumes a separate artifact.

On an elevated disposable Windows Server with Node 24 and IIS, set TT_WINDOWS_MATERIAL_REAL=1 and run tests/e2e/windows-material-custody-real.test.js and tests/e2e/windows-material-real.test.js. The Core CI Windows material matrix also runs native source tests on Server 2022 and 2025 with fixtures and OpenBao. Tests own their sites, certificate store and temporary service-account task; do not use production stores. These source tests do not replace signed API/worker/installed-agent testing on separate hosts.

Windows issuer qualification is separate from IIS consumption. Use an enrolled Windows service with an approved `acme-windows` command profile running acme.sh, an HTTPS OpenBao KV v2 store, a protected issuer token file and an exportable ACME domain key. Qualify `windows-openbao-publication-v1` only after the signed issue and renewal claims publish the exact provider version and fingerprint and recover from an interrupted write under the Windows service identity. Production manifests omit this capability until that evidence is accepted.

## Promotion

Qualify each capability against its intended native package and real target, including approval, authorization, interruptions, recovery and verified cleanup. Azure also needs its protected lab and distinct issuer/consumer identities. Staging and cleanup each need their own installed-agent campaigns. Obtain independent evidence acceptance before changing any production manifest.
