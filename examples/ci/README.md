# Request a certificate renewal from CI

These manual GitHub Actions and GitLab CI examples request an existing certificate's renewal through the operator API. They require Node 24, CertOps, an eligible certificate with a renewal profile and agent, and an operator connection for the target workspace. Enable `MCP_OPERATOR_INTERFACE_ENABLED` and `MCP_OPERATOR_WRITES_ENABLED` and have a workspace manager or owner enable **Allow MCP renewal requests**. Enterprise also requires an eligible license. Cloud requires an eligible plan and a deployment exposing the operator write routes. [Core configuration](../../docs/CONFIGURATION.md#assistant-mcp-operator-interface)

Create a connection for a workspace manager with the `mcp:identity:read`, `mcp:renew:request`, and `mcp:requests:read` scopes. The connection is bound to that user and workspace; its authority remains limited by their current role and policy. The session-authenticated `POST /api/v1/workspaces/:id/operator/connections` returns the `ttopc_` credential once. Store it immediately as a protected CI secret. It is distinct from a `ttx_` executor token. For the interactive enrollment alternative, see the [local adapter setup](../../packages/mcp/README.md#install-and-connect).

Copy [github-actions.yml](github-actions.yml) to `.github/workflows/`, or copy [gitlab-ci.yml](gitlab-ci.yml) as `.gitlab-ci.yml` on a GitLab version that supports pipeline inputs. Retain `examples/ci/renew-certificate.cjs`. Protect the default branch and the `tokentimer` environment, restrict who can start jobs, and use a trusted runner. Use required reviewers where the plan supports them. In GitLab, disable pipeline variable overrides and store the credential as a masked, protected variable. Set `TOKENTIMER_URL` to the trusted HTTPS origin and `TOKENTIMER_WORKSPACE_ID` to the expected workspace ID in protected configuration. The script checks the connection's workspace before acting. [GitHub deployment reviews](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/review-deployments), [GitLab CI/CD variables](https://docs.gitlab.com/ci/variables/)

1. Run `preview` with the identity ID. Review the returned operation, issuer effect, approval authority, plan ID, hash and expiry against the certificate in TokenTimer. If `hasWarnings` is true, check the workspace policy and pause setting before submitting. A preview creates no job and expires after ten minutes.
2. Run `submit` separately with the reviewed `TOKENTIMER_PLAN_ID`, `TOKENTIMER_PLAN_HASH` and a new UUID in `TOKENTIMER_REQUEST_ID`. Retain those exact values and the same connection for retries. If the response is lost, retry the same submission; do not generate a new UUID. If the preview expired before acceptance or policy changed, preview and review again. Record the returned request record ID.
3. Run `status` with `TOKENTIMER_REQUEST_RECORD_ID`. It checks once: active states return exit code 0, terminal failure or `unknown_effect` returns 2, and transport or validation errors return 1. `pending_approval` requires a different authorized person to approve in TokenTimer; `pending` is queued without human approval. CI approval does not replace TokenTimer approval. Check the final job and its evidence, and verify the installed or served certificate where applicable. Reconcile `unknown_effect` before another request.

## Schedule a Vault scan and import

Create a [workspace automation token](../../docs/AUTHENTICATION.md#workspace-automation-tokens) with `scan` and `import`. Store it as `TOKENTIMER_AUTOMATION_TOKEN` and a restricted Vault credential as `VAULT_TOKEN` in a file only the scheduler account can read. In that file, also set `TOKENTIMER_URL` and `VAULT_ADDR` to HTTPS URLs and `VAULT_MOUNTS` to a comma-separated list of KV v2 or PKI mounts.

```cron
15 2 * * * /usr/bin/node --env-file=/etc/tokentimer/vault-scan.env /opt/tokentimer/examples/ci/vault-scan-import.cjs
```

The script reports success without printing scan data. It exits nonzero on HTTP failures, incomplete scans, and item import errors. It does not request cleanup.
