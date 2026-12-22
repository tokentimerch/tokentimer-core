# Windows agent requirements and configuration

## Choose a host

Use a supported Windows Server host, Node.js 22 or 24, and an elevated PowerShell session. The host needs outbound HTTPS to the TokenTimer API. For IIS work, create the site and listener first. The agent updates bindings; it does not create sites.

For **Windows Certificate Store only**, use the generic signed agent with system Node.js. The 0.22.0 checks cover [AD CS](../adcs.md) and [ACME](../dns-and-acme.md#windows-acme-store-only-issuance) on Windows Server 2019 and 2025 (AMD64, en-US, RSA 2048), in addition to Server 2022. AD CS needs a domain member. These checks do not qualify IIS consumer updates on the two additional versions. [Qualification details](../../../../.github/maintainers/certops/e2e-qualification.md#store-only-evidence-for-0220)

The agent also needs Windows PowerShell 5.1 (`powershell.exe`, present by default on Windows Server) at runtime to read the machine certificate store and the `http.sys` bindings. Without it, discovery and IIS deploys fail closed. It works on any display language and under Constrained Language Mode. It is verified on Windows Server 2019 and 2022 (en-US) and Windows Server 2025 (de-DE and fr-FR).

For discovery of non-SNI IIS sites with host headers, install IIS Management Scripts and Tools (`Web-Scripting-Tools`). Without its `WebAdministration` module, the agent retains the HTTP.sys binding but cannot safely associate those sites with it.

## Prepare config.json

Write your policy first, then run the installer: it keeps an existing `config.json` and only creates one when absent. Command profile names and target selectors are read when the agent starts, so prepare them before the first registration. With a loopback `http` API address, pass `--allow-insecure-local-http` and also add `"allowInsecureLocalHttp": true` to a hand-written `config.json`. For an already enrolled agent, follow [unattended Windows upgrades](../operations.md#unattended-windows-upgrades).

For a new installation, use the setup guide's elevated PowerShell folder command before saving the policy. It creates `C:\ProgramData\TokenTimerAgent` and `state` with protected Administrators/SYSTEM access and refuses existing or linked paths. If either already exists, preserve its configuration and state; follow [Windows configuration maintenance](../../windows-maintenance.md) rather than recreating or replacing it.

Save `config.json` and any DNS credentials file as UTF-8 without a byte order mark. Windows PowerShell 5.1 `Set-Content -Encoding utf8` adds one and the agent refuses the file. Use Notepad, or `[IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding($false)))`.

Windows state is protected with `icacls` ACLs. Local Administrators can access and edit `config.json`; credential files remain restricted to the agent identity and SYSTEM. A failed permission check stops the operation.

For a protected config that even an elevated editor cannot change, follow [Windows configuration maintenance](../../windows-maintenance.md). Never delete enrolled identity or keys to get past an access error.

## Private API CA

For a private API CA, set `caBundlePath` in the agent configuration. `--ca-bundle` applies to a new configuration. The classic installer preserves supported per-service CA flags as Node arguments and copies an explicit machine `NODE_USE_SYSTEM_CA` value when the service has no override. It strips inherited `NODE_OPTIONS` and `NODE_PATH`, including preloads. If machine `NODE_OPTIONS` contains CA settings, or preflight rejects the Node version, set a supported per-service trust policy or select a supported Node version before retrying. This configures API trust only. The agent does not pass `NODE_EXTRA_CA_CERTS` or `REQUESTS_CA_BUNDLE` to the ACME client or DNS hook. Configure trust for those programs separately. Upgrades require a verified existing application. Preserve credentials, keys and state if preflight refuses the installation.

## Package availability

Bundled Node.js packages remain unavailable for deployment. They use the Windows Program Files folder for both the app and state under `TokenTimerAgent`, with a protected installation ACL. The installer accepts only fresh installations and refuses existing agent directories, state or services, upgrades and uninstall. Preserve retained files after failure and contact support. Windows Server 2019/2022/2025 amd64 acceptance and the publisher-signed install command remain pending. Rollback and ARM64 require separate qualification. Use the generic archive and protected system Node.js below.

Follow the [bundled runtime](https://github.com/tokentimerch/tokentimer-core/issues/542) and [release signatures and SBOM](https://github.com/tokentimerch/tokentimer-core/issues/537) issues for packaging updates.

[Return to installation](../install-windows.md#install)
