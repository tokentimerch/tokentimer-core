# Windows agent requirements and configuration

Use the [generic archive with system Node.js](../install-windows.md). The native service host runs as LocalSystem. The installer puts the app in `C:\ProgramData\TokenTimerAgent\app` and configuration, credentials and keys in `C:\ProgramData\TokenTimerAgent\state`.

## Choose a host

- Windows PowerShell 5.1 (`powershell.exe`) reads the machine certificate store and HTTP.sys bindings. Without it, discovery and IIS deployment stop. It supports Constrained Language Mode and any display language. Tests covered Windows Server 2019 and 2022 (en-US) and 2025 (de-DE and fr-FR).
- For non-SNI IIS sites with host headers, install IIS Management Scripts and Tools (`Web-Scripting-Tools`). Without `WebAdministration` the agent keeps the HTTP.sys binding but cannot reliably associate it with those sites.
- For **Windows Certificate Store only**, use the generic signed agent. The 0.22.0 checks extend [AD CS](../adcs.md) and [ACME](../dns-and-acme.md#windows-acme-store-only-issuance) coverage from Server 2022 to 2019 and 2025 (AMD64, en-US, RSA 2048). [Those checks](../../../../.github/maintainers/certops/e2e-qualification.md#store-only-evidence-for-0220) exclude IIS consumer updates on the two additional versions.

## Prepare config.json

For a new host, open the [dashboard setup guide](../../setup-guide.md#open-the-guide) and choose your certificate task. Run the **Create protected folders** command in Windows PowerShell 5.1 as Administrator. It creates the protected agent and state folders and refuses existing or linked paths. If either exists, follow [Windows maintenance](../../windows-maintenance.md).

Save [local policy](../configuration.md) in `state\config.json` before registration. The agent reads command profiles and target selectors at startup. Keep `execution.enabled` set to `false`. For loopback HTTP development only, add `"allowInsecureLocalHttp": true` to a hand-written configuration and pass `--allow-insecure-local-http`.

Save `config.json` and DNS credentials as UTF-8 without a byte order mark. Windows PowerShell 5.1 `Set-Content -Encoding utf8` adds one and the agent refuses the file. Use Notepad or `[IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding($false)))`.

The agent checks access with `icacls`. Administrators can edit the configuration in place. Only the agent identity and SYSTEM have access to credentials. If a permission check fails, stop and [check access](../../windows-maintenance.md#edit-configuration-without-losing-identity).

## Private API CA

Pass `--ca-bundle` with the PEM file when the installer creates the configuration. For an existing file set `caBundlePath` yourself. This replaces the default trust store for API requests. [Configure ACME and DNS trust separately](../../windows-maintenance.md#keep-private-ca-trust-paths-separate). The agent does not forward `NODE_EXTRA_CA_CERTS` or `REQUESTS_CA_BUNDLE` to those programs.

The classic installer keeps supported per-service CA flags as Node arguments. Without a service override, it copies an explicit machine `NODE_USE_SYSTEM_CA`. It strips inherited `NODE_OPTIONS` and `NODE_PATH`, including preloads. If machine `NODE_OPTIONS` contains CA settings or the Node version fails preflight, configure supported service trust or select a supported Node version before retrying.

## Package availability

Packages with bundled Node.js are still under test. They support fresh installations only, with the app and state under Program Files. The installer refuses existing files, state or services. Upgrades and removal are unavailable. Preserve any files left after a failure and contact support. Tests for these packages are still pending on Windows Server 2019, 2022 and 2025 (AMD64). The signed install command, rollback and ARM64 also need testing.

Follow the [bundled runtime](https://github.com/tokentimerch/tokentimer-core/issues/542) and [release signatures and SBOM](https://github.com/tokentimerch/tokentimer-core/issues/537) issues for packaging updates.

[Return to installation](../install-windows.md#install)
