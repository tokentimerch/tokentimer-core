# Check an AD CS enrollment

For a pending or uncertain request, [recover the original enrollment](recovery.md). For overdue renewals, [check the preflight status](renewal.md#automatic-preflight-refresh).

## Operator states

| State | Meaning | Operator action |
|---|---|---|
| Issuer configuration | An AD CS issuer exists with CA config and template under **Renewals → AD CS issuers**. | Complete CA/template preflight and pin a CA certificate before **New AD CS profile** can select it. This alone does not enroll. |
| CA/template preflight | The chosen agent ran **Run check** for that CA config and template. Verdicts and CA certificates are stored for that agent. | Fix unsafe template or CA flags, or add the matching enrollment rule, then run the check again on the agent that will enroll. |
| Confirmed CA public-key pin | You chose **Use this certificate** on a safe check. Enrollment accepts only that pin. | After a CA key change, run the check again and pin the new certificate. Same-key CA renewals need no action. |
| Agent readiness | A domain-joined Windows agent is online, has the enrollment rule, declares the certificate DNS name, and can reach the CA. | Join the domain, install the agent, grant template Read and Enroll, add the rule and target selector, restart `TokenTimerAgent`. |
| Preflight freshness (24h) | A safe preflight older than 24 hours is not usable for renewal start or cached pin reuse. | A due automatic renewal requests a fresh check when an eligible agent is available; the dashboard may show **Waiting for CA check** meanwhile. If it does not complete, check agent availability, policy and the CA, then retry the check. |
| Enrollment eligibility | Renewal can create an enrollment when the profile is attached, automation is on, lead time applies, preflight is fresh and pinned, and an agent declares a fresh `adcs-enroll-v1`. | Confirm the agent is online, heartbeating, and declares `adcs-enroll-v1`. Issuer or profile setup alone does not start enrollment. |
| Pending CA approval | Dashboard **Awaiting CA approval**: the CA accepted the request and holds it. Polled about every 15 minutes; not resubmitted. | Approve or deny on the CA. The 14-day limit starts when the CA accepts the request. |
| Submission uncertainty | Dashboard **Submission uncertain** (`ADCS_DISPOSITION_UNKNOWN`): submit started without a trustworthy result. | Reconcile with the CA RequestId, or **Abandon** then **Free the key**. Do not resubmit. |
| Validation deferral | Dashboard **Validation deferred**: certificate issued but CRL/OCSP was unreachable to the agent service account. Nothing installed yet. | Restore revocation reachability for the computer account. After 24 hours the enrollment expires and the key is removed. |
| Capacity deferral | Certificate row shows **At CA capacity**: this CA already has as many renewals in flight as it allows. | Wait; it continues when an earlier renewal for that CA finishes. A job waiting on approval may still need attention. |
| Deployment completion | Enrollment reached **Installed**: the certificate was validated and accepted into the store. An IIS destination also updates and verifies its binding; a store-only destination does not activate a service. | Verify any service that uses the certificate separately. No further enrollment action unless a later renewal is due. |
| **Waiting for CA check** | Renewal-path badge: a fresh CA check is required (`waiting_for_fresh_preflight`). | A due automatic renewal requests the check on an eligible agent. If it does not complete, inspect the agent and issuer check; run it manually if needed. Confirm the CA key independently before pinning a changed key. |
| **No AD CS support** | Pending-job label: no candidate agent has a fresh `adcs-enroll-v1` declaration (`adcs_enroll_capability_unavailable`). | Upgrade to a Windows agent build that declares `adcs-enroll-v1`, keep it online, and confirm a recent heartbeat. |

## Troubleshooting

These are the error codes the product returns. Each one names the operator action.

| Code | What to do |
|---|---|
| `issuer_not_allowlisted` | Check the local enrollment rule for this CA, template, DNS names and key algorithm; restart `TokenTimerAgent` after a change. If the rule matches, inspect CA safety and connectivity. A failed safety check does not submit a certificate request. |
| `ADCS_TEMPLATE_UNSAFE` | Use the template common name. The template must be schema version 2 or later, schema version 3 or later for EC, and Server Authentication only. Publish it on that CA. |
| `ADCS_CA_CONFIG_UNSAFE` | Clear `EDITF_ATTRIBUTESUBJECTALTNAME2` and set `IF_ENFORCEENCRYPTICERTREQUEST` (`0x200`). Run the check again. |
| `ADCS_CA_KEY_UNPINNED` | Run the CA check on the agent that will enroll, then pin a CA certificate. The check stores that certificate and the template OID on the agent. A check on a different agent does not prepare this one. |
| `ADCS_CA_UNREACHABLE` | Open TCP 135 and the CA's dynamic RPC range from the agent to the CA. The same request is retried. The 14-day limit has not started. |
| `ADCS_DISPOSITION_UNKNOWN` | The enrollment is **Submission uncertain**. Reconcile with the CA's RequestId, or abandon it and free the key. Do not submit it again. |
| `ADCS_CERTIFICATE_INVALID` | The CA returned a certificate that failed the name, Server Authentication, template, or chain check. Nothing was installed. Correct the template or the profile names, then start a new enrollment. |
| `ADCS_CA_KEY_CHANGED` | Independently verify the changed key, then [pin it and check again](../adcs.md#operator-sequence). A renewal that keeps the same key needs no action. |

A denied request can also carry a CA result. Console text is localized and is not used.

| HRESULT | When | What to do |
|---|---|---|
| `0x80094014` `CERTSRV_E_ADMIN_DENIED_REQUEST` | submit or retrieve | A CA manager denied the request. |
| `0x80094012` `CERTSRV_E_TEMPLATE_DENIED` | submit | Grant Read and Enroll on the template to the computer account, or to a group that contains it. |
| `0x80094800` `CERTSRV_E_UNSUPPORTED_CERT_TYPE` | submit | Publish the template on that CA, and use the template common name. |
| `0x80094811` `CERTSRV_E_KEY_LENGTH` | submit | Choose a key the template allows. |
| `0x80094003` `CERTSRV_E_BAD_REQUESTSTATUS` | submit | Choose the key algorithm the template allows. |
| `0x80070005` `E_ACCESSDENIED` | retrieve | That RequestId belongs to another requester. |
| `0x80094004` `CERTSRV_E_PROPERTY_EMPTY` | retrieve | Retrieval did not establish a certificate for this RequestId. This code alone does not prove deletion or denial; verify the request on the configured CA and preserve the key. |
| `0x800706BA` `RPC_S_SERVER_UNAVAILABLE` | submit, no response file | The CA never received the request. The same request is retried. |
| `0x800706BF` `RPC_S_CALL_FAILED_DNE` | submit, no response file | Same as unreachable: nothing was submitted. |

Any other result after submit has started is uncertain. Do not resubmit it.

For a request already recorded as pending, the frozen `pendingTimeout` bounds polling from its original acceptance time; the default is 14 days. If retrieval remains uncertain at that deadline, the enrollment becomes **Submission uncertain**, with `ADCS_RETRIEVAL_RECONCILIATION_REQUIRED`. Automatic polling stops and the RequestId, journal, CSR and key are preserved. Inspect the CA, then reconcile the existing RequestId or explicitly abandon the enrollment. Ordinary pending expiry still uses signed cleanup of the exact unaccepted key; investigate any unacknowledged cleanup job rather than assuming that a displayed expiry proves key removal.

A lost or ambiguous submit response has no proven acceptance time and does not start the pending timer: use the reconciliation or abandonment [procedure for uncertain submissions](recovery.md#uncertain-submission). Do not infer a safe key deletion from a missing CA row or an HRESULT alone.

[CA key changes](recovery.md#ca-key-change) · [Enrollment deadlines](policy.md) · [AD CS setup](../adcs.md)
