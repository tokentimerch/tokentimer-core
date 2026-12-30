# Run a manual integration scan with an automation token

Use a workspace automation token to preview provider inventory from a terminal or a manually started CI job, then import the findings you choose. This requires a build that exposes **Manage automation tokens** in **Workspaces**. The feature is not available on older builds without that action. A scan does not create an auto-sync configuration or change the provider.

## Create a workspace token

1. As a workspace manager or owner, open **Workspaces**, select the target workspace, and choose **Manage automation tokens**.
2. In **Create automation token**, name the token and choose a lifetime of 1 to 365 days (default: 90). **Run provider scans** (`scan`) and **Import scan results** (`import`) are selected by default. Clear `import` for scan-only jobs. Leave `cleanup` off.
3. Select **Create token** and copy the `ttauto_` secret before dismissing it. Save it in your secret store as `TOKENTIMER_AUTOMATION_TOKEN`. To stop access, revoke the token on the same page. The token is valid only for the workspace where you created it.

## Scan and import

Send `Authorization: Bearer` and `Content-Type: application/json` to your TokenTimer HTTPS origin. Do not send cookies or use the dashboard's CSRF token. Supply the provider credentials separately in the scan request body. They must have provider permissions for the account and resources you want to inspect.

1. Send a `POST` to `/api/v1/integrations/{provider}/scan`. Use `aws`, `azure` (Azure Key Vault), `azure-ad` (Microsoft Entra ID), `gcp`, `github`, `gitlab`, or `vault` (Vault and OpenBao) in place of `{provider}`.
2. Review the result before importing. Verify that it contains `scan_id`, that the requested scopes completed, and that the returned `items` are the findings you intend to save. If the scan failed, was truncated or has no `scan_id`, fix the cause and scan again. If there are no items, stop: there is nothing to import.
3. With the same token, `POST` the top-level `scan_id` and the selected `items` unchanged to `/api/v1/integrations/import`. For Vault or OpenBao, use `/api/v1/integrations/vault/import` instead. If you send `workspace_id`, it must match the token. Automation imports update only records linked to the same source identity. A manual record with the same name and location stays separate.
4. Check `error_count` even on HTTP `201`, which can include item errors. Open **Tokens** in the target workspace and verify the imported records' source and expiry. These records describe provider inventory; they are not credentials for TokenTimer or for the provider. In **Audit**, select **This workspace** to find events by token name or prefix. **My actions** shows only personal activity.

For a token-based scan, send these JSON fields. Use provider credentials with read access to the requested inventory.

| Provider | Fields |
| --- | --- |
| `aws` | `accessKeyId`, `secretAccessKey` and, for temporary credentials, `sessionToken`. Set `region` (default `us-east-1`) or use `"scanMode":"all-regions"`. |
| `azure` | `vaultUrl` and `token` |
| `azure-ad` | `token` |
| `gcp` | `projectId` and `accessToken`. Set `include.certificates` to `true` to scan certificates. |
| `github` or `gitlab` | `baseUrl` and `token` |
| `vault` | `address`, `token` and optional `mounts`. Match the case and trailing slash, as in `["Ops/"]`. Before importing, check that `summary` lists exactly the requested mounts. Older servers can also return names that differ only in case. |

For GitHub, add `"include":{"tokens":false}` to the scan body before applying the completeness check below. GitHub cannot list personal access tokens, so its default summary includes an informational entry.

### Example: preview GitLab inventory

In Bash, load `TOKENTIMER_AUTOMATION_TOKEN` and a separate `GITLAB_SCAN_TOKEN` from your secret store. Set `TOKENTIMER_URL` to your TokenTimer HTTPS origin. The example uses GitLab.com; replace `https://gitlab.com` for a self-managed GitLab. Use Bash, `curl` with `--fail-with-body`, and `jq` with shell tracing off. Review the preview privately. Enter `yes` to import every item or press Enter to cancel. The example deletes temporary files on exit.

```bash
(
  set +x
  set -euo pipefail
  umask 077
  : "${TOKENTIMER_URL:?}" "${TOKENTIMER_AUTOMATION_TOKEN:?}" "${GITLAB_SCAN_TOKEN:?}"
  export GITLAB_SCAN_TOKEN
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  printf 'Authorization: Bearer %s\n' "$TOKENTIMER_AUTOMATION_TOKEN" >"$work/auth"
  post() {
    curl --fail-with-body --silent --show-error --header @"$work/auth" \
      --header 'Content-Type: application/json' --data-binary @- \
      "$TOKENTIMER_URL/api/v1/integrations/$1" >"$work/$2.json" || {
        jq -r '.code? | strings | select(test("^[A-Z][A-Z0-9_]{0,79}$"))' "$work/$2.json" >&2
        return 1
      }
  }
  jq -n '{baseUrl:"https://gitlab.com",token:env.GITLAB_SCAN_TOKEN,maxItems:500}' |
    post gitlab/scan scan
  if ! jq -e '(.scan_id | type == "string" and length > 0) and
    (.items | type == "array") and (.summary | type == "array" and length > 0) and
    all(.summary[]; .complete == true)' "$work/scan.json" >/dev/null; then
    printf '%s\n' 'GitLab scan incomplete or missing scan ID. Nothing imported. Check permissions and item limits.' >&2
    jq -r '.summary[]? | select(.complete != true) |
      (if (.sourceKind | IN("gitlab-project-token","gitlab-group-token","gitlab-pat","gitlab-deploy-token","gitlab-trigger-token","gitlab-ssh-key"))
       then .sourceKind else "unknown scope" end) + (if .truncated == true and (.error | not) then " (truncated)" else " (incomplete)" end)' "$work/scan.json" >&2
    exit 1
  fi
  jq '.items[] | {name, location}' "$work/scan.json"
  if jq -e '.items | length == 0' "$work/scan.json" >/dev/null; then exit 0; fi
  read -r -p 'Import all listed items? Type yes to continue: ' answer
  if [ "$answer" != yes ]; then exit 0; fi
  jq '{scan_id, items}' "$work/scan.json" |
    post import import
  jq '{created_count, updated_count, error_count, errors: [.errors[]? | {item, code, field}]}' "$work/import.json"
  jq -e '.error_count == 0' "$work/import.json" >/dev/null
)
```

## If the run fails

- For `400 INTEGRATION_HOST_ALLOWLIST_DENIED`, ask your administrator to compare the host in the scan URL with the list named in `setting`.
- For `400 INTEGRATION_PRIVATE_ADDRESS_BLOCKED`, review [integration base URLs](CONFIGURATION.md#integration-base-urls) with your administrator.
- For `401`, check the automation token and the provider credential.
- For `403 EBADCSRFTOKEN`, send the `ttauto_` token without cookies. For other `403` responses, check scope, workspace, scan provenance and provider permissions. Keep the cleanup selection unchanged.
- HTTP `429`: Check both TokenTimer and provider rate limits. Honor `Retry-After` when present.
- Import item errors: Some records may already be saved. Review the failed items in the private preview or find the import summary (`TOKENS_IMPORTED`) in **Audit**. Check **Tokens** before retrying.

Cleanup is optional, destructive, and not needed to import inventory. It requires `import` and `cleanup`, `cleanup.enabled: true` and `cleanup.provider` in the import body, and the top-level `scan_id` from a fresh, eligible persisted scan. See [Cleanup and removal](AUTO_SYNC.md#cleanup-and-removal) before enabling it.

For repeat runs, see the [Vault CI and scheduler examples](../examples/ci/README.md). For built-in scheduled scans, see [Enable a schedule](AUTO_SYNC.md#enable-a-schedule).
