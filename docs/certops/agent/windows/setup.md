# Windows agent requirements and configuration

## Choose a host

Use a supported Windows Server host, machine-wide Node.js 22 or 24, and an elevated Windows PowerShell 5.1 session (`powershell.exe`) for installation. The host needs outbound HTTPS to the TokenTimer API. For IIS work, create the site and listener first. The agent updates bindings; it does not create sites.

For **Windows Certificate Store only**, use the generic signed agent with machine-wide Node.js. The 0.22.0 checks cover [AD CS](../adcs.md) and [ACME](../dns-and-acme.md#windows-acme-store-only-issuance) on Windows Server 2019 and 2025 (AMD64, en-US, RSA 2048), in addition to Server 2022. AD CS needs a domain member. These checks do not qualify IIS consumer updates on the two additional versions. [Qualification details](../../../../.github/maintainers/certops/e2e-qualification.md#store-only-evidence-for-0220)

The agent also needs Windows PowerShell 5.1 (`powershell.exe`, present by default on Windows Server) at runtime to read the machine certificate store and the `http.sys` bindings. Without it, discovery and IIS deploys fail closed. These reads work on any display language. They are verified on Windows Server 2019 and 2022 (en-US) and Windows Server 2025 (de-DE and fr-FR).

App Control for Business (WDAC) and AppLocker enforcement are **not qualified yet**: the agent has not been tested with a real policy. In the restricted PowerShell mode they impose, discovery and the agent's file checks work, but jobs that target the Windows Certificate Store destination fail. Test your policy on a separate host first. [Details](../windows-runtime.md#restricted-powershell)

For discovery of non-SNI IIS sites with host headers, install IIS Management Scripts and Tools (`Web-Scripting-Tools`). Without its `WebAdministration` module, the agent retains the HTTP.sys binding but cannot safely associate those sites with it.

## Prepare config.json

These preparation steps apply only to the generic archive. The [package with bundled Node.js](#package-availability) requires a fresh host. Do not create `C:\ProgramData\TokenTimerAgent` for it. Install first, then configure `C:\Program Files\TokenTimerAgent\state\config.json` and restart the service before assigning jobs.

For the generic archive, write your policy first, then run the installer. It keeps an existing `config.json` and only creates one when absent. Command profile names and target selectors are read when the agent starts, so prepare them before the first registration. With a loopback `http` API address, pass `--allow-insecure-local-http` and also add `"allowInsecureLocalHttp": true` to a hand-written `config.json`. For an already enrolled agent, follow [unattended Windows upgrades](../operations.md#unattended-windows-upgrades).

For a new installation, use the setup guide's elevated PowerShell folder command before saving the policy. It creates `C:\ProgramData\TokenTimerAgent` and `state` with protected Administrators/SYSTEM access and refuses existing or linked paths. If either already exists, preserve its configuration and state; follow [Windows configuration maintenance](../../windows-maintenance.md) rather than recreating or replacing it.

Save `config.json` and any DNS credentials file as UTF-8 without a byte order mark. Windows PowerShell 5.1 `Set-Content -Encoding utf8` adds one and the agent refuses the file. Use Notepad, or `[IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding($false)))`.

Windows state is protected with `icacls` ACLs. Local Administrators can access and edit `config.json`; credential files remain restricted to the agent identity and SYSTEM. A failed permission check stops the operation.

For a protected config that even an elevated editor cannot change, follow [Windows configuration maintenance](../../windows-maintenance.md). Never delete enrolled identity or keys to get past an access error.

## Private API CA

For a private API CA, set `caBundlePath` in the agent configuration. `--ca-bundle` applies to a new configuration. The classic installer preserves supported per-service CA flags as Node arguments and copies an explicit machine `NODE_USE_SYSTEM_CA` value when the service has no override. It strips inherited `NODE_OPTIONS` and `NODE_PATH`, including preloads. If machine `NODE_OPTIONS` contains CA settings, or preflight rejects the Node version, set a supported per-service trust policy or select a supported Node version before retrying. This configures API trust only. The agent does not pass `NODE_EXTRA_CA_CERTS` or `REQUESTS_CA_BUNDLE` to the ACME client or DNS hook. Configure trust for those programs separately. Upgrades require a verified existing application. Preserve credentials, keys and state if preflight refuses the installation.

## Package availability

A package with bundled Node.js is in preparation for Windows Server 2019, 2022 and 2025 on amd64. It is not published yet: the exact publisher-signed files must first pass installation tests on all three versions. It installs the app and state in `C:\Program Files\TokenTimerAgent`, needs no Node.js on the server and leaves the machine PATH unchanged. It supports new installations, [repair](recovery.md#repair-a-package-with-bundled-nodejs) and uninstall. It refuses to replace another version or a generic installation. Upgrades, rollback and ARM64 need separate tests. Until a release lists `tokentimer-agent-<version>-windows-amd64.tgz`, use the generic archive with machine-wide Node.js.

Follow the [bundled runtime](https://github.com/tokentimerch/tokentimer-core/issues/542) and [release signatures and SBOM](https://github.com/tokentimerch/tokentimer-core/issues/537) issues for packaging updates.

[Return to installation](../install-windows.md#install)
