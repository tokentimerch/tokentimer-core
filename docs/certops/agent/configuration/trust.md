# Agent trust and revocation settings

## Trust-store commands

Trust-anchor distribution (`trust-anchor-deploy-v1`) resolves its platform-native
update command through this same `allowedCommands` map, under dedicated
profile names that no other job family uses:

| Profile name | Platform | Typical `argv` |
|--------------|----------|----------------|
| `trust-store:update-ca-certificates` | Debian/Ubuntu | `["/usr/sbin/update-ca-certificates"]` |
| `trust-store:update-ca-trust` | RHEL/Fedora | `["/usr/bin/update-ca-trust", "extract"]` |
| `trust-store:certutil` | Windows | `["certutil.exe"]` |
| `trust-store:update-ca-certificates-fresh` | Debian/Ubuntu, `revoke-trust` only | `["/usr/sbin/update-ca-certificates", "--fresh"]` |

The `-fresh` profile is optional and only consulted on the Debian
`revoke-trust` path: `update-ca-certificates` without `--fresh` does not
prune a just-removed anchor's dangling `/etc/ssl/certs` symlink, so
configuring this profile lets revoke self-heal that symlink instead of only
warning about it (`debian_fresh_command_ref_missing` in the result's
`metadata`). It is never consulted for `distribute-trust`, and RHEL has no
equivalent flag.

Because these names are distinct from every ACME/reload profile, a renewal-only
agent grants no trust-store command execution, and a trust-only agent grants no
renewal command execution. An agent whose policy omits the profile for its own
platform rejects a trust job with `command_not_allowlisted` before attempting
any mutation, on every platform including Windows: a "renew-only" agent (no
`allowedCommands` profiles configured at all) refuses `distribute-trust`/
`revoke-trust` the same way regardless of which platform it runs on.

## Revoke at the issuing CA

**Do not configure this yet.** The packaged agent does not offer the capability
while its qualification is pending, so no request can be sent. The steps below
are for a later release. They cover file certificates issued by a Linux agent
with its own Certbot account, on self-hosted Core.

1. Map the account in the agent's `config.json`, as below. The file already holds
   the workspace and agent IDs; **Certificate details** shows the managed
   certificate ID.
2. Allow the directory in `policy.allowedCaEndpoints` and the CA's OCSP/CRL
   origins in [`observedRevocation`](#check-revocation).
3. Run `chmod -R go-w` on the `accounts` folder. After a copy or restore,
   also run `chmod 600` on the account’s `private_key.json` file. Only the
   owner may read the key.
4. Restart the agent and renew the certificate. That renewal records the account.
   Once available, [request the revocation](../../certificate-details.md#request-revocation-at-the-ca).
   If **CA revocation** does not appear, look for `Certbot account` in the agent
   and API logs, correct the cause and renew again.

```json
"issuerRevocationMappings": [{
  "workspaceId": "<workspace ID>", "registrationId": "<managed certificate ID>", "agentId": "<agent ID>",
  "accountId": "<Certbot account directory name>", "accountUri": "<uri from its regr.json>",
  "directoryUrl": "https://acme.example.test/directory", "approvedOrigin": "https://acme.example.test",
  "accountDirectory": "/opt/tokentimer-agent/state/acme/certbot/config/accounts/acme.example.test/directory/<accountId>"
}]
```

Only the current certificate can be revoked: after a renewal, contact the CA to
revoke the previous one. The agent must reach the CA directly at a public
address, without a proxy.

Only fresh OCSP or CRL evidence confirms the revocation. Partitioned CRLs, used
by large public CAs, are not supported yet. Automatic checks stop after 7 days or
at certificate expiry. If you restore both the database and the agent state from
before a request, that request is sent again.

## Check revocation

An agent can check whether the certificates it finds are revoked. It contacts
only the CRL and OCSP origins that you approve in its local configuration.
TokenTimer lists the addresses that certificates advertise and prepares the
setting. It cannot change the agent, and an address read from a certificate is
never contacted before you approve it.

The check needs an OCSP address or a complete CRL. Let's Encrypt and Google Trust
Services publish only partitioned CRLs, which the agent cannot read yet. Their
certificates stay without a result.

### Approve origins

You need the workspace manager or admin role, an agent that has reported a
certificate, and administrator access to the agent host.

1. Open **Certificate Management**, then the **Certificates** tab. Open the
   certificate and find **Revocation check**.
2. Select **Review addresses**. Each address shows its CA, whether it serves a
   CRL or OCSP, and whether the agent may contact it. If the list is partial
   or the approval counts disagree, check `config.json` on the agent. Keep
   existing approvals until **Refresh** shows a complete, consistent list.
3. Select the addresses you recognize. This also turns on **Check revocation on
   this agent**. The console prepares the setting and the commands of the next
   steps for this agent.
4. On the agent host, keep a copy of the configuration file. Skip this step if
   the agent does not run: the copy must be a version that works.

   Linux:

   ```bash
   sudo cp -p /opt/tokentimer-agent/state/config.json /opt/tokentimer-agent/state/config.json.bak
   ```

   Windows, in an elevated PowerShell session:

   ```powershell
   Copy-Item C:\ProgramData\TokenTimerAgent\state\config.json C:\ProgramData\TokenTimerAgent\state\config.json.bak
   ```

5. Open `config.json` as an administrator and look for `observedRevocation`.
   - **Already in the file:** replace its `enabled` and `allowedOrigins`. Keep
     its other settings, and any approved address that the console counts but
     cannot list. Do not add a second `observedRevocation`: the agent uses only
     the last one.
   - **Not in the file:** paste the whole setting, with its last comma, on a
     new line directly after the first `{`.

   ```json
     "observedRevocation": {
       "enabled": true,
       "allowedOrigins": [
         "http://pki.example.test"
       ]
     },
   ```

6. Restart the agent, then check that it still runs. The restart command does
   not report an error in the file.

   Linux:

   ```bash
   sudo systemctl restart tokentimer-agent
   sleep 3; systemctl is-active tokentimer-agent; sudo journalctl -u tokentimer-agent -n 5 --no-pager
   ```

   Windows, in an elevated PowerShell session:

   ```powershell
   Restart-Service TokenTimerAgent
   Start-Sleep 3; Get-Service TokenTimerAgent; Get-Content C:\ProgramData\TokenTimerAgent\state\host.log -Tail 5
   ```

   - **`active` on Linux or `Running` on Windows:** the agent runs. Its log may
     still show older errors. A line about OBSERVE-ONLY mode is normal: the agent
     checks revocation in that mode too.
   - **Any other state:** see
     [The agent does not restart](#the-agent-does-not-restart).

7. The agent scans its certificates when it starts. Wait a minute, then select
   **Refresh**: the console says whether the agent applied the change. A scan of
   hundreds of certificates, or an address that does not answer, takes longer.

An origin is a scheme, a host, and a port, without a path. Allow the origins of
both base and delta CRLs, and of every CA in the chain except the root.
Approve the CRL for an intermediate CA even when it lists the root as its issuer.

### Remove an origin or stop checks

To remove an origin, clear it in **Review addresses**, then apply the new
setting with steps 4 to 7. To stop all checks, turn off **Check revocation on
this agent** and apply the setting the same way. The agent still lists
addresses, but contacts none, even those that stay approved. To start checks
again, turn the same setting on.

A revocation confirmed earlier stays visible until a later check replaces it.

### The agent does not restart

An error in `config.json` keeps the agent stopped, and its renewals with it. The
check of step 6 then shows `activating` on Linux or `Stopped` on Windows, and
the log names the error. If it gives a line number, check that line and the one
above for a missing or extra comma or brace. Otherwise check the origin format
and save the file as UTF-8 without a byte order mark.
Correct the file or put the copy back, then repeat step 6.

Linux:

```bash
sudo cp -p /opt/tokentimer-agent/state/config.json.bak /opt/tokentimer-agent/state/config.json
```

Windows, in an elevated PowerShell session:

```powershell
Copy-Item C:\ProgramData\TokenTimerAgent\state\config.json.bak C:\ProgramData\TokenTimerAgent\state\config.json
```

### Troubleshoot a check

**Revocation check** shows why a certificate has no current result.

| Message | Cause | Action |
|---------|-------|--------|
| **Revocation checks are turned off** | The agent configuration turns these checks off. | Select **Review addresses** and turn on **Check revocation on this agent**. Approving a new address also turns it on. |
| **No address approved** | The checks are turned on, but `allowedOrigins` is empty. | Select **Review addresses** and approve the addresses you recognize. |
| **Address not approved** | The certificate or its chain uses another origin. | Select **Review addresses** and approve it if you recognize it. |
| **Server unreachable** | The connection failed or timed out. | From the agent host, check DNS, the firewall, and the server. |
| **Address refused for safety** | The name resolves to a loopback, link-local, or cloud metadata address. | Correct the DNS record or remove the origin. |
| **Server sent a redirect** | Redirects are never followed. | Publish the response at the address in the certificate. |
| **Server returned an error** | An approved address answered with an HTTP error. | Check that the CRL or OCSP service is published at this address. If IIS serves an AD CS delta CRL, [allow the `+` in its name](#ad-cs-delta-crls-on-iis). |
| **Server certificate not trusted** | The HTTPS certificate of an approved address could not be verified. | Correct that certificate, or install its CA in the trust store of the host. |
| **Response too large** | The response exceeds 8 MiB. | Use OCSP or a smaller CRL. |
| **Response out of date** | The next update time has passed. | Publish a new CRL or OCSP response, then check the host clock. |
| **Response could not be verified** | The response is malformed, not signed by the issuing CA, or an OCSP response that includes the certificate of the issuing CA. | Check which CA the server publishes for. In the last case, remove that certificate from the OCSP responses or publish a CRL. |
| **Certificate unknown to the server** | The OCSP server does not know the certificate. | Check that it is configured for the issuing CA. |
| **Format not supported** | The CA offers only LDAP or a restricted CRL scope, such as the partitioned CRLs of Let's Encrypt and Google Trust Services. | For a private CA, publish a complete HTTP CRL or an OCSP address. For a public CA, leave the agent as it is. |
| **No address in the certificate** | The certificate or a CA above it lists neither a CRL nor an OCSP address. | Add one to the CA configuration. New certificates will include it. |
| **Chain not trusted** | The agent host does not trust the root CA. | Install the root, or list it in `trustAnchorFiles`. |
| **CA certificates unavailable** | The agent cannot read its trusted CAs, or an intermediate CA is missing. | Check that the files in `trustAnchorFiles` and `intermediateFiles` exist and are readable. |
| **Several CA chains found** | A cross-signed CA gives the certificate more than one trusted chain. | For a private CA, remove the cross-signed CA certificate from the certificate file, `intermediateFiles`, or the CA store of the host. For a public CA, keep it: some clients need it. |
| **Too many CA certificates** | The host supplies more CA certificates than one check accepts. | Remove the CA certificates you do not need. |
| **Check could not run** | The verification program returned no result. | Check that the installation is complete, then restart the agent. |
| **Report not usable** | The last report was incomplete or inconsistent. | Check the host clock and update the agent, then restart it to start a scan. |
| **Last check out of date** | The last signed response has expired. | Check that the agent is running and can reach the approved addresses. |
| **Not checked yet** | No agent has reported a check for this certificate. | Update the agent if it is older, then restart it. It scans its certificates when it starts. |
| **No reason reported** | The agent is older and does not report reasons. | [Update the agent](../operations.md#upgrade-and-uninstall). |

Results that are unknown, disabled, or out of date never count as a valid
certificate status.

### Network and trust limits

Revocation checks connect directly to each responder; they do not use proxy environment variables or follow redirects. DNS answers containing loopback, link-local, or cloud metadata addresses are refused, as are responses larger than 8 MiB. Publish a directly reachable HTTP(S) endpoint and allow its origin.

Private addresses are permitted once you approve their origin, because internal
PKI servers use them. Approve only servers you know.

HTTP(S) base and delta CRLs are supported.
LDAP-only locations and restricted CRL scopes are unsupported. The agent uses
Node’s system trust API when available. If system trust is unavailable, supply
PEM trust anchors. Root trust anchors themselves have no revocation check.
Upgrade the control plane and console before agents. An older agent keeps
working, but reports neither addresses nor reasons.

Each reported observation is retained as workspace evidence; the inventory shows
the latest result and, when a check fails, the last verified result. Evidence
has no separate revocation retention setting and is deleted with the workspace.

#### AD CS delta CRLs on IIS

By default, IIS refuses the `+` in the name of an AD CS delta CRL with HTTP
404.11, and certificates checked through that CRL get no result. Set the request
filtering option `allowDoubleEscaping` to `true` only on the dedicated CRL
publication directory, then verify the URL from the agent. This relaxes request
filtering for that directory.

[Agent configuration](../configuration.md) · [Trust distribution and signing-key rotation](../trust-and-key-rotation.md)
