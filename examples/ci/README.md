# Request a certificate renewal from CI

Use the manual GitHub Actions or GitLab CI workflow to preview, request and check one renewal of an existing managed certificate. Use Node 24 and a TokenTimer build that exposes the `renew` automation-token scope and renewal API. Enable CertOps and verify the certificate has an eligible renewal profile and agent. This workflow does not need MCP flags or an assistant connection, and does not enable future automatic renewal.

## Configure the runner

1. As a manager or owner, open **Workspaces**, select the target workspace and choose **Manage automation tokens**. Create a token with **Preview, request and check certificate renewals** (`renew`). Deselect the default scan and import scopes if this credential is only for renewal. Save the one-time `ttauto_` secret as `TOKENTIMER_AUTOMATION_TOKEN`. It is not an executor token (`ttx_`) or [MCP assistant credential](../../packages/mcp/README.md#install-and-connect).
2. Copy [github-actions.yml](github-actions.yml) to `.github/workflows/`, or copy [gitlab-ci.yml](gitlab-ci.yml) as `.gitlab-ci.yml`. The GitLab example requires [pipeline-level inputs](https://docs.gitlab.com/ci/inputs/#for-a-pipeline), introduced in GitLab 17.11. Retain [renew-certificate.cjs](renew-certificate.cjs) at `examples/ci/renew-certificate.cjs`.
3. Protect the default branch and the `tokentimer` environment, restrict who can start jobs, and use a trusted runner. Use required reviewers where supported. In GitLab, disable pipeline variable overrides and store the credential as a masked, protected variable. Set `TOKENTIMER_URL` to the trusted HTTPS origin (no API path) and `TOKENTIMER_WORKSPACE_ID` to the target workspace UUID. Copy the UUID from the workspace URL (the workspace query parameter) or its agent installation command. The workspace must match the token. See [GitHub deployment reviews](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/review-deployments) and [GitLab CI/CD variables](https://docs.gitlab.com/ci/variables/).

If you used an MCP operator connection in CI, replace the workflow and use the new CI secret. Finish or reconcile requests already submitted through MCP using their original connection or **Jobs** in TokenTimer. The workspace token cannot read requests owned by that connection. Keep MCP operator connections for assistants.

## Preview, submit and check status

The script uses the token as a bearer credential without cookies. The routes below are relative to `/api/v1/workspaces/{workspaceId}/automation-renewals`.

1. Open the certificate in **Certificate Management**. Under **Certificate operations > Advanced certificate diagnostics**, copy **Certificate identity UUID** into `TOKENTIMER_IDENTITY_ID`. **Managed certificate ID** identifies a different record. Run `preview` (`POST /preview` with `identityId`). Review the returned issuer effect, approval authority, plan ID, hash and expiry against the certificate in TokenTimer. If `hasWarnings` is true, check **Job approval**, the workspace pause setting and agent availability. A preview creates no job and expires after ten minutes. A job can wait for an eligible agent. Resolve any open order or pending publication before submitting.
2. Run `submit` separately with the reviewed `TOKENTIMER_PLAN_ID`, `TOKENTIMER_PLAN_HASH` and a new caller UUID in `TOKENTIMER_REQUEST_ID`. It sends `POST /requests` with `planId`, `planHash` and `requestId`. If the outcome is unknown, retry with the same token and exact inputs, including the original request ID. If the API confirms the preview expired before acceptance or policy changed, preview and review again. Save the returned `requestRecordId` for status checks. It differs from the `requestId` you supplied.
3. Run `status` with `TOKENTIMER_REQUEST_RECORD_ID` (`GET /requests/{requestRecordId}`). It checks once: active and successful states exit 0, terminal failure or `unknown_effect` exits 2, and transport or validation errors exit 1. An exit code of 0 does not mean the certificate was renewed. For `pending_approval`, a manager or admin other than the token creator opens **Certificate Management > Jobs**, reviews `jobId` and selects **Approve** before `approvalExpiresAt` (24 hours from submission). With **Job approval** off, `pending` is queued immediately. Automation tokens and assistants share the workspace limit for requests awaiting approval.

Use the same token to check status again. Revoking or replacing it blocks access with that credential but does not cancel submitted jobs. In that case check **Jobs** and **Audit** in the target workspace. If the runner reports `reconciliationRequired`, inspect the job evidence and the destination before submitting anything else. For a successful job, verify the installed or served certificate where applicable.

## Schedule a Vault scan and import

Create a [workspace automation token](../../docs/MANUAL_INTEGRATION_SCANS.md#create-a-workspace-token) with `scan` and `import`. Run the script from the same checkout as the examples on Node 24. Check the [Vault policy](../../docs/configuration/vault.md#minimum-policy), including read access to KV v2 data for this example. Verify that the API can reach Vault and that its [integration address policy](../../docs/CONFIGURATION.md#integration-base-urls) permits the host, especially on private networks. In a file only the scheduler account can read, save the TokenTimer secret as `TOKENTIMER_AUTOMATION_TOKEN` and a restricted Vault credential as `VAULT_TOKEN`. In that file, also set `TOKENTIMER_URL` and `VAULT_ADDR` to HTTPS URLs and `VAULT_MOUNTS` to a comma-separated list of KV v2 or PKI mounts.

```cron
15 2 * * * /usr/bin/node --env-file=/etc/tokentimer/vault-scan.env /opt/tokentimer/examples/ci/vault-scan-import.cjs
```

For GitHub Actions, copy [github-vault-scan.yml](github-vault-scan.yml) to `.github/workflows/` and retain [vault-scan-import.cjs](vault-scan-import.cjs). Configure the same URLs and mounts as variables and the two tokens as secrets in the protected `tokentimer-vault` environment. The workflow can run on the default branch from **Run workflow** or daily at 02:15 UTC. Use a trusted runner that can reach TokenTimer.

Match the case of each mount in `VAULT_MOUNTS`. For example, `Ops/` and `ops/` are separate mounts. If an older server includes both when you requested one, the script stops before import. Check the spelling and update the server before retrying.

The script never requests cleanup. It stops on HTTP failures, incomplete scans and import errors without printing scan data.

- If TokenTimer uses a private CA, configure the scheduler to trust that CA using `NODE_EXTRA_CA_CERTS` before starting Node.
- Keep CertOps publication bundles on a separate mount. Names containing a percent sign can leave the scan incomplete. Remove mounts with excluded paths from `VAULT_MOUNTS`.
- Deleted KV versions can remain listed. If Vault omits deletion details, allow metadata reads for those paths so TokenTimer can confirm deletion. An unconfirmed read failure stops the entire import.
- If the script stops on an incomplete scan, look for `Vault API request failed` in the TokenTimer API log to identify a failed request.
