# Microsoft AD CS

The Windows agent can enroll and renew certificates from an enterprise Active Directory Certificate Services CA. The service runs as `LocalSystem` and authenticates as the computer account. The private key stays on the host. TokenTimer does not store CA credentials.

A job with issuer kind `adcs` enrolls only when a local enrollment rule names that exact CA and template, a confirmed pin and fresh preflight exist on the enrolling agent, and that agent has declared `adcs-enroll-v1`. Creating an issuer, or selecting it on a profile, does not issue a certificate by itself. See [ADR-0014](../../adr/0014-certops-adcs-issuer-and-async-enrollment.md).

Use a released agent that declares this qualified capability. If it is absent, AD CS enrollment is unavailable on that package; do not edit its capability manifest to enable it. Qualification-lab capability overrides are not an operator installation step.

Cloud Pro and Team, and the Enterprise dashboard, include this issuer under **Renewals**. The CA stays on your network. Neither product stores CA credentials.

Linux hosts, and Windows hosts that are not domain-joined, do not enroll over DCOM. Put AD CS enrollment on a domain-joined Windows agent, or keep an [ACME gateway in front of AD CS](dns-and-acme.md#acme-gateway-in-front-of-ad-cs).

<a id="where-the-agent-runs"></a>
<a id="qualification-scope"></a>
<a id="firewall"></a>
<a id="certificate-template"></a>
<a id="template"></a>
<a id="ca-flags"></a>
<a id="ca-config"></a>
<a id="enrollment-rules"></a>

## Before you start

[Host](adcs/prerequisites.md#where-the-agent-runs) · [Qualification](adcs/prerequisites.md#qualification-scope) · [Firewall](adcs/prerequisites.md#firewall) · [Template](adcs/prerequisites.md#certificate-template) · [CA flags](adcs/prerequisites.md#ca-flags) · [CA config](adcs/prerequisites.md#ca-config) · [Enrollment rules](adcs/prerequisites.md#enrollment-rules)

<a id="create-the-issuer"></a>

<a id="operator-sequence"></a>

## Check the CA before you request a certificate

For domain-client trust, see [Distribute AD CS trust with Group Policy](../adcs-gpo-trust.md).

Workspace managers and owners can configure AD CS issuers, confirm CA keys and create renewal profiles. Viewers see a disabled setup choice that explains the required role on hover or keyboard focus; system administrator status alone does not replace workspace membership. Start the dashboard's **Preferences → Setup guide** or **Certificate Management → Settings → CertOps quickstart**, choose the Microsoft CA goal and Windows Server, and select your existing agent when appropriate.

1. Prepare a domain-joined Windows member and a published server-authentication template. Give its computer account, or a dedicated group, **Read and Enroll** on that template. For IIS deployment, also prepare the site and HTTPS binding.
2. Merge one complete [enrollment rule](adcs/prerequisites.md#enrollment-rules) into the existing config; preserve `agentId`, credentials, pins and custody state. Declare the target DNS name and enable store discovery. For IIS renewal, confirm the actual IIS registration appears in **Certificates**.
3. Complete the [signed no-op smoke check](install-windows.md#verify). Keep local `execution.enabled: true` and `execution.dryRun: true` through the CA checks. The no-op proves signed dispatch/reporting; it does not validate later enrollment permissions.
4. [Add the issuer](adcs/renewal.md#create-the-issuer) and run its real **read-only** CA/template check on the agent that will enroll. Compare the returned certificate/key with one obtained independently through your trusted CA administration channel, then pin the selected CA key. Do not choose solely because a certificate is newest.
5. Choose **Run post-pin check** in the setup guide and wait for **Post-pin CA and template checks passed**. Outside the guide, open the issuer in **Renewals → AD CS issuers**, choose **Check again**, select the agent that will enroll, and choose **Run check**. After the safe result, set local `execution.dryRun: false` and restart before enrollment. A signed preflight in `mode: dry_run` is blocked; the real read-only check is allowed with local protection on.

<a id="renewal-profile"></a>
<a id="automatic-preflight-refresh"></a>

## Choose where to install

For a package that declares the separately qualified `windows-store-only-adcs-v1` capability, choose **Issue from Microsoft CA**, the confirmed issuer, the owning agent and the DNS names. The certificate is installed with its protected key in `LocalMachine\My`; IIS is not required. Installation does not configure or verify a live service. Renewal is off until explicitly enabled and uses the same agent. When renewal is due, TokenTimer requests a fresh CA check automatically if needed; check the agent and CA if it remains pending. The previous certificate is retained; configure and verify any service separately. If this capability is absent, the store-only action is unavailable.

[Store renewal and IIS consumers](adcs/renewal.md#store-renewal) · [Independent IIS renewal](adcs/renewal.md#independent-iis-renewal) · [Renewal profile](adcs/renewal.md#renewal-profile) · [Automatic preflight refresh](adcs/renewal.md#automatic-preflight-refresh)

**Renewal profiles** is the shared list on that page, and it is listed first. ACME profiles appear there after an issuance. **AD CS issuers**, further down, only prepares a private CA. Confirm an issuer there before **New AD CS profile** can select it.

<a id="per-enrollment-timing-and-certificate-policy"></a>
<a id="validation-deferral-deadline"></a>
<a id="operator-states"></a>
<a id="pending-approval"></a>
<a id="uncertain-submission"></a>
<a id="installation-recovery"></a>
<a id="ca-key-change"></a>
<a id="revocation"></a>
<a id="troubleshooting"></a>
<a id="signed-response-validation"></a>

## Related

- [Enrollment policy](adcs/policy.md#per-enrollment-timing-and-certificate-policy) · [Validation deadline](adcs/policy.md#validation-deferral-deadline) · [Signed response validation](adcs/policy.md#signed-response-validation)
- [Job states](adcs/troubleshooting.md#operator-states) · [Error codes](adcs/troubleshooting.md#troubleshooting) · [Pending approval](adcs/recovery.md#pending-approval) · [Uncertain submission](adcs/recovery.md#uncertain-submission) · [Installation recovery](adcs/recovery.md#installation-recovery)
- [CA key change](adcs/recovery.md#ca-key-change) · [Revocation](adcs/policy.md#revocation)
- [Current state index](../CURRENT_STATE.md) · [Install on Windows](install-windows.md) · [DNS and ACME](dns-and-acme.md) · [Windows runtime](windows-runtime.md) · [Certificate details](../certificate-details.md) · [ADR-0014](../../adr/0014-certops-adcs-issuer-and-async-enrollment.md)
