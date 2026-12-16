# Microsoft AD CS

Microsoft Active Directory Certificate Services (AD CS) can issue certificates to Windows servers in your domain. The agent uses the server's computer account to contact the certificate authority (CA). The private key stays on the server. TokenTimer stores no CA credentials.

Use a released [Windows agent](install-windows.md) that lists `adcs-enroll-v1`. Never edit its capability manifest. For Linux or a host outside the domain, use an [ACME gateway](dns-and-acme.md#acme-gateway-in-front-of-ad-cs).

<a id="where-the-agent-runs"></a>
<a id="qualification-scope"></a>
<a id="firewall"></a>
<a id="certificate-template"></a>
<a id="template"></a>
<a id="ca-flags"></a>
<a id="ca-config"></a>
<a id="enrollment-rules"></a>

## Before you start

- Check the [host requirements](adcs/prerequisites.md#where-the-agent-runs), [tested configurations](adcs/prerequisites.md#qualification-scope) and [firewall access](adcs/prerequisites.md#firewall). Use a member server. Domain controllers are unsupported.
- Publish a [Server Authentication template](adcs/prerequisites.md#certificate-template). Grant the computer account Read and Enroll. Check the [CA flags](adcs/prerequisites.md#ca-flags).
- Copy the [CA config](adcs/prerequisites.md#ca-config) and template name into one [local enrollment rule](adcs/prerequisites.md#enrollment-rules). Include the DNS scope and key algorithm. Add the DNS name to `declaredTargetSelectors`, enable store discovery and [restart without replacing the identity or keys](../windows-maintenance.md#edit-configuration-without-losing-identity). For IIS, confirm the existing HTTPS binding appears in **Certificates**.

<a id="create-the-issuer"></a>

<a id="operator-sequence"></a>

## Check the CA before you request a certificate

Use a workspace manager or owner account. System administrator status alone is insufficient. Open **Preferences → Setup guide** or **Certificate Management → Settings → CertOps quickstart**. Choose Microsoft CA, Windows Server and the enrolling agent.

1. [Test a signed job](../agent.md#test-a-signed-job). Keep `execution.enabled: true` and `execution.dryRun: true` through both CA checks.
2. [Create the issuer](adcs/renewal.md#create-the-issuer). Run the real read-only CA and template check on the agent that will enroll. A signed preflight with `mode: "dry_run"` is blocked.
3. Compare the returned certificate and public key with a copy obtained independently from your CA administrator. Pin the verified key with **Use this certificate**. Choosing the newest certificate alone is unsafe.
4. Choose **Run post-pin check** on the same agent. Wait for **Post-pin CA and template checks passed**. Outside the guide, use **Renewals → AD CS issuers → Check again**, select that agent and choose **Run check**.
5. Review the destination and permissions. Once the second check passes, set `execution.dryRun: false` and restart `TokenTimerAgent` before enrollment.

<a id="renewal-profile"></a>
<a id="automatic-preflight-refresh"></a>

## Choose where to install

- **Windows Certificate Store only** requires `windows-store-only-adcs-v1`. Choose **Issue from Microsoft CA**, the confirmed issuer, owning agent and DNS names. Select the Store option. Check the certificate and key in `LocalMachine\My`. [Enable Store renewal](adcs/renewal.md#store-renewal) separately.
- **Existing IIS binding:** [Create a renewal profile](adcs/renewal.md#renewal-profile) and attach it to the binding only, not its Store copy. The profile does not select an agent. An eligible online agent must declare the DNS name and pass the issuer check. When renewal runs, check **Agent output**, the Personal store and **IIS rebinding**, then [verify the certificate IIS serves](../verify-live-service.md#windows-and-iis). [Stop automation before changing or removing the binding](adcs/renewal.md#independent-iis-renewal).

Creating an issuer or profile alone does not issue a certificate. See [automatic CA checks](adcs/renewal.md#automatic-preflight-refresh) and [domain trust with Group Policy](../adcs-gpo-trust.md).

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
