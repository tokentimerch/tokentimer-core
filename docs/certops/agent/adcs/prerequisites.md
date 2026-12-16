# Prepare a Windows host for AD CS

Check the CA and template before you [create the issuer](../adcs.md#operator-sequence). Use the same CA and template names in the dashboard and on the agent.

## Where the agent runs

Install the agent on a domain-joined Windows member. The service runs as `LocalSystem` and authenticates to the CA with Kerberos as `DOMAIN\HOST$`. Grant Read and Enroll on the template to that computer account, or to a group that contains it.

Do not install the agent on a domain controller. That placement is not qualified.

The transport is DCOM, the `certreq` default. The agent never passes `-rpc` to `certreq`. Enrollment web services (CES and CEP) are not part of this release.

## Qualification scope

Check the [Windows requirements](../windows/setup.md#choose-a-host) and the release notes for your package. The [0.22.0 Store-only checks](../../../../.github/maintainers/certops/e2e-qualification.md#store-only-evidence-for-0220) on Server 2019 and 2025 do not qualify IIS consumer updates on those hosts.

Only the Windows Server versions and display languages named as qualified in the release notes are supported. These are not part of the 0.18.0 qualification:

- Agents on a domain controller.
- Windows Server 2016 and earlier.
- Two-tier hierarchies with an offline root.
- Real elapsed 24-hour retention and 14-day pending timers. They are not waited out in qualification.
- Native crash and lost-response experiments. Recovery is covered by journal, API and PostgreSQL tests.

## Firewall

The member needs outbound TCP 135 (the RPC endpoint mapper) and the CA's dynamic RPC range, to the CA. Blocking TCP 135 makes the submit fail before the CA records a request. The agent then retries the same request. It does not create a second request for a submit that never arrived. The error is `ADCS_CA_UNREACHABLE`, and the 14-day approval limit has not started.

## Certificate template

The template name in the issuer wizard is not created by TokenTimer. It is the template common name already published on the enterprise CA.

In Certificate Templates (`certtmpl.msc`), copy the **Template name**. A display name such as "Web Server" can hide a template name such as `WebServer`. Publish that template on the issuing CA, and grant Read and Enroll to the agent computer account (`DOMAIN\HOST$`) or to a group that contains it.

Type that same template name in the wizard. The dashboard does not list the CA catalog. The name must also appear, with the same CA, in the agent [enrollment rule](#enrollment-rules). A pair that is not in that rule is rejected before the CA is contacted.

<a id="template"></a>

Use a template the CA publishes, schema version 2 or later. The extended key usage must be exactly Server Authentication (`1.3.6.1.5.5.7.3.1`). The application policy must be Server Authentication only. Client Authentication, Any Purpose, Smart Card Logon, Certificate Request Agent, or a missing extended key usage all fail the check. A CA will sometimes issue a certificate that also carries Client Authentication. The check does not treat that as safe.

EC keys need schema version 3 or later. The profile offers P-256 and P-384. On schema version 2, an EC key is refused. On schema version 3 or later, a key algorithm other than the template's algorithm is refused. A requested key smaller than the template minimum is refused. Schema version 1 is refused.

The error is `ADCS_TEMPLATE_UNSAFE`.

## CA flags

The check reads two CA settings and refuses with `ADCS_CA_CONFIG_UNSAFE` when either check fails:

- `policy\EditFlags` must not include `EDITF_ATTRIBUTESUBJECTALTNAME2`. The agent never sends a `SAN:` request attribute.
- `CA\InterfaceFlags` must include `IF_ENFORCEENCRYPTICERTREQUEST` (`0x200`), so certificate requests stay encrypted.

If the computer account cannot read either value, the check refuses. An enrollment rule can set `operatorAttested` to `true` for that CA after you have verified the flags yourself. Leave it unset otherwise. Attestation applies only to unreadable flags. A known unsafe value always refuses enrollment, including when the other flag is unreadable and `operatorAttested` is true.

Before generating a key for a new enrollment, and before resuming an enrollment that has not yet submitted its CSR, the agent reads the current template and CA settings again. It checks the template identity, server-auth-only policies, schema, minimum key size, and requested key algorithm against the frozen enrollment. Schema 2 supports RSA; newer schemas must explicitly match the requested RSA or ECDSA algorithm. Missing or ambiguous required attributes refuse enrollment with `ADCS_TEMPLATE_UNSAFE`. Unsafe CA settings refuse with `ADCS_CA_CONFIG_UNSAFE`; an unmatched CA key refuses with `ADCS_CA_KEY_UNPINNED`.

A successful check can be reused for up to five minutes between key generation and the first submit within the same execution. Each new execution reads the settings again. A safety refusal while recovering an unused key records the refusal and removes only that enrollment's unused container. A refusal before the CSR exists records no CSR or issued-certificate evidence. Already submitted requests keep their frozen issuer and follow retrieval and certificate validation; later template edits do not turn a pending request into a new submission. Signed terminal cleanup also remains independent of CA availability.

## CA config

CA config is `DNS host\CA name`. The host is the CA computer's DNS name. The CA name is the name in the Certification Authority console, which can differ from the Windows computer name. Use that exact string in the issuer wizard and in the agent enrollment rule.

Example: `ca01.corp.example.com\Corp Issuing CA`.

The CA name may use letters, digits, spaces and `. _ ( ) -`, up to 64 characters. It is the part after the backslash, so it carries neither the server name nor a backslash. The template is the template common name, not its display name: letters, digits and `. _ -`, up to 64 characters, no spaces. The agent rejects a `config.json` rule that breaks these patterns at start.

## Enrollment rules

Merge this rule into the enrolled agent's `config.json`; do not replace the file. `TokenTimerWebServer` is an example of a custom, published schema-2-or-later server-authentication template that permits RSA. Match its actual name, DNS scope and key policy:

```json
{
  "adcs": {
    "enrollmentRules": [
      {
        "caConfig": "ca01.corp.example.com\\Corp Issuing CA",
        "template": "TokenTimerWebServer",
        "dnsScopes": ["corp.example.com"],
        "keyAlgorithms": ["rsa"]
      }
    ]
  }
}
```

`caConfig` is `host\CA name`. `template` is the template common name. The pair must match the issuer exactly. A preflight or enrollment whose pair is not in this list is rejected with `issuer_not_allowlisted` (the check shows this reason, for example when the rule does not name this exact CA and template) and does not contact the CA. Separate CA and template allowlists are not used, because the cross product would allow pairs nobody chose.

Enrollment additionally requires `dnsScopes` and `keyAlgorithms` on one matching rule. Every requested SAN, the target name and any SNI name must equal a DNS scope or be beneath it at a dot boundary: `corp.example.com` covers `web.corp.example.com`, but not `evilcorp.example.com`. Use DNS zones without `*.` prefixes. `dnsScopes` accepts 1–32 unique ASCII zones; names are matched case-insensitively. `keyAlgorithms` accepts one or both of `rsa` and `ecdsa`; template key-size and curve constraints still apply separately. DNS permission on one rule cannot combine with key permission on another. Empty or malformed explicit lists prevent agent startup. A CA/template-only rule can perform read-only issuer preflight but cannot authorize enrollment.

**Operator action:** add explicit DNS and key constraints before enabling enrollment, then restart the service. Public issuer confirmation, profile changes and immutable signed snapshots cannot broaden these host-local permissions. Tightening a rule refuses later continuations and deletes only their exact unaccepted key; an accepted or installing key requires installation reconciliation and is preserved. Terminal cancellation/expiry cleanup remains available even after local rules change.

When the agent confirms that an automatic renewal was refused before creating a key or submitting a request, TokenTimer retries after 15 minutes, then 30 minutes, then hourly. Correct the rule and restart the agent. Older agents and other refusals may not provide this confirmation and are not retried automatically; investigate their enrollment history before taking further action.

Restart `TokenTimerAgent` after you save the rule. The certificate DNS name on the renewal profile must be in `declaredTargetSelectors`. Add the name there and restart the agent. The next heartbeat publishes it. An empty list does not remove the last name. If the issuer wizard stays on "Waiting for the agent to report the preflight verdict", confirm the agent is online, that this rule names the same CA and template, and that the agent build advertises AD CS preflight.

[Return to the CA checks](../adcs.md#operator-sequence)
