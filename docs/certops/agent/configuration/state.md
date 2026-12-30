# Agent state and registration

For service paths see [Config directory](../configuration.md#config-directory).

Resolution order (`resolveConfigDir`): explicit argument >
`TOKENTIMER_AGENT_CONFIG_DIR` env var > OS default. OS defaults:

- Linux/macOS: `~/.config/tokentimer-agent`
- Windows: `%APPDATA%\tokentimer-agent`

On Linux/macOS the directory uses mode 0700. On Windows the agent restricts
access with ACLs: local Administrators can traverse the state directory and
edit `config.json` in place, while agent secrets retain separate restricted
ACLs. The installer also repairs legacy configuration permissions during an
upgrade without changing the configuration. Use an elevated editor that writes the existing file in place; editors
that replace it may need a different save method because Administrators cannot
create or delete files in the state directory. Restart the service after edits.
A local administrator can take ownership of files, so these ACLs do not protect
secrets from a determined administrator.

## State files

| File | Contents | Mode |
|------|----------|------|
| `config.json` | [Agent settings](../configuration.md#config-reference-configjson) | 0600; Windows: agent, SYSTEM and Administrators |
| `credential` | Registration credential `ttagent_<id>_<secret>` | 0600 |
| `signing-key-pin.json` | Pinned control-plane job-signing public key (`signingKeyId`, `publicKeyPem`) | 0600 |
| `replay-store.json` | Consumed-nonce replay cache (default location) | 0600 |
| `keys/` | Agent-generated private keys, `<certificateId>.key.pem` (default location) | dir 0700, keys 0600 |
| `outbox/` | Durable queue of terminal results/evidence awaiting control-plane acknowledgement (default location); drained on restart before new claims. Retention-capped at 5000 entries / 7 days; a transient (unclassified) delivery failure is quarantined into `outbox/dead-letter/` once it has both been retrying for 48 hours **and** made at least 8 delivery attempts, so a long control-plane outage cannot discard an entry the agent has barely tried to deliver | dir 0700, files 0600 |
| `outbox/dead-letter/` | Quarantined outbox entries that kept failing transiently past the 48-hour age ceiling and the 8-attempt floor, or failed with a permanent error immediately, plus entries whose file became unreadable and stayed that way past the 7-day cap. Pruned on the same cadence as `outbox/`: entries whose quarantine time (not the original job's completion time) is more than 30 days ago, or beyond 5000 entries, are deleted. Not drained automatically; inspect and clear manually if control-plane acknowledgement is unrecoverable for an entry | dir 0700, files 0600 |
| `job-journal/` | Side-effect journal, `<jobId>-<attemptId>.json`, written before the first external mutation; an unresolved entry blocks automatic re-execution (see [Execution](../execution.md)) | dir 0700, files 0600 |
| `trust-receipts/` | Agent-local ownership receipt for `distribute-trust`/`revoke-trust`, one file per `(store, fingerprintSha256)`; proves this agent installed a given anchor before a later `revoke-trust` is allowed to remove it (see ADR-0012 decision (d)) | dir 0700, files 0600 |
| `trust-work/` | Scratch working directory for the trust-store executor (e.g. staging a PEM before `certutil`/`update-ca-certificates`/`update-ca-trust`); not durable state, safe to clear when the agent is stopped | dir 0700 |
| `registration-id.json` | Client-generated `registrationId` for encrypted registration recovery; cleared once the credential is durably stored | 0600 |
| `bootstrap.env` | Bootstrap token, written by the installer and **deleted by the agent** after its first successful registration (best-effort; delete it yourself if it survives) | 0600 |
| `acme/` | certbot (`config`/`work`/`logs`) and acme.sh (`home`/`config-home`, incl. the `dnsapi/dns_certops.sh` symlink) working state, kept here so both stay writable under `ProtectSystem=strict`. Holds the ACME account keys and, in `acme.sh/accounts/`, the EAB HMAC keys | dir 0700 |

### First-run registration

With no stored credential, the agent requires `TOKENTIMER_AGENT_BOOTSTRAP_TOKEN`
(and optionally `TOKENTIMER_AGENT_BOOTSTRAP_TOKEN_ID`) in the environment.
After registration, the agent removes the staged bootstrap token from `bootstrap.env` on a best-effort basis. Registration stores
the assigned `agentId` in `config.json`, the issued credential in
`credential`, and, when the register response carries one, pins the control
plane's job-signing public key in `signing-key-pin.json` (trust-on-first-use,
ADR-0003). A stored credential with no `agentId` in `config.json` is an
inconsistent config directory and aborts startup.

### Encrypted registration recovery

A lost register response can be replayed within a short window by presenting
the same authenticated bootstrap token plus the original `registrationId`.
`registrationId` is a client-generated identifier (string, 1-128 chars,
pattern `^[A-Za-z0-9_.:-]+$`; UUID v4 recommended) sent on every register
attempt (`registerBody.registrationId`, agent-protocol envelope
`messageType: "register"`). The agent persists it under the config dir
(`registration-id.json`, 0600) before sending register and clears it only
after the credential is durably written locally, so a crash between
receiving the credential response and persisting it locally is recoverable:
restart reuses the same `registrationId` and the server replays the
identical `{ agentId, credential, protocolVersion, signingKeyId?,
signingPublicKeyPem? }` response rather than rejecting the bootstrap token as
already spent. A retry with a *different* `registrationId` against an
already-spent token remains a hard rejection, so a single token can only
ever mint one agent identity. The control plane stores that replay credential
as an AES-256-GCM encrypted
envelope in `certops_agent_registration_replays` (never plaintext). Decrypt
happens only on that authenticated replay path
(`apps/api/services/certops/registrationCredentialCrypto.js`). The API process
requires `CERTOPS_REGISTRATION_ENCRYPTION_KEY` (64 hex chars = 32 bytes) and
fails closed if it is missing or malformed. Replay TTL defaults to 15 minutes
and is overridable via `CERTOPS_REGISTRATION_REPLAY_TTL_MS` (positive
milliseconds). Expired replay rows are deleted by the CertOps maintenance
worker's `registration-replay-sweep`.

[Configuration](../configuration.md) · [Operations](../operations.md)
