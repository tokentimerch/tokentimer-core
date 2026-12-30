# Certificate details: locations and management

CertOps shows one certificate per SHA-256 fingerprint in a workspace. A
certificate can appear at several locations and be registered through several
integrations without creating separate certificate entries.

## Inventory filters and search

The inventory search matches public properties across all management sources:
certificate and identity IDs, names, SANs, issuers, serial numbers, algorithms,
validity dates, key modes, source types and references, and token/profile IDs.
Source filters include observed locations as well as management provenance.
Use the short fingerprint to tell same-name certificates apart. The inventory
lists confirmed Windows certificate-store or IIS use when the location is
visible to your role. In Asset Inventory, expiry and a linked certificate's
retirement are shown separately.
The default **All (except retired)** view excludes certificates manually retired
as revoked or decommissioned. An observed revocation remains visible there and
also appears under **Revoked**; select **Decommissioned** for that retirement
state. Fresh presence evidence on a retired certificate adds **Still observed**.
**Show unmanaged** includes identities without an open management period and
remains available while its count loads or cannot be retrieved.
Key references and deployment paths are searchable only for roles allowed to
read them. Workspace viewers cannot infer those values through search results.

## What each role sees

Every workspace member can follow certificates, their state, jobs and error
codes. Server and agent names, paths, certificate stores, bindings, cluster
resources and messages written by agents are visible to workspace managers and
admins. For a viewer the dashboard says that these details are hidden, and the
API returns them as null or leaves them out. Certificate, identity, location,
target, job and audit records that lost a value carry `topologyRedacted: true`.
Job search and certificate ordering use only fields the caller can read.

When a certificate has no common name or alternative name, discovery uses
the organization in the certificate or a short fingerprint. **Operator action:**
For an older certificate that still shows a host name, wait for the next
automatic scan or restart the discovery agent to run a scan. A matching
observation refreshes generated fields on an asset linked to that source alone.
Review any edited or shared asset separately. Historical records keep their
original values.

## Observed locations

This section answers **“Where has this certificate been seen?”** Each endpoint,
file path, certificate-store slot, or service binding is a separate location.
A stored copy does not establish service use. Failed checks, disconnected
agents, deleted monitoring, and stale evidence mean uncertain presence, not removal.
The table explains why: **Monitoring ended**, **Not checked recently**, or
**Needs verification**. An **Observed** badge requires fresh presence evidence.

Deleting and recreating an endpoint monitor does not create another location.
The default view shows one row per endpoint URL, preferring its current monitor.
**Show previous observations** reveals older monitor records; these are history,
not extra current locations. Up to 20 locations and 20 previous observations per
location are returned, with full counts. File paths on different hosts and
separate service bindings remain distinct. Unknown visibility at a genuinely
unmonitored location is still shown and still matters for decommissioning.
Seeing a certificate does not by itself configure automatic renewal.

Open **Observation history** under **Observed locations** and select a
registration. Filter by verdict or date in local time. Managers can also search
locations. History covers the current fingerprint across its management periods.
Discovery gaps may leave the history empty, so use current evidence to verify
removal or check results.

## Certificate management

This section answers **“Through which registrations does CertOps track or
renew this certificate?”** A registration may be a manual import, an endpoint
checker, an agent, or an integration. Tracking and automatic renewal are
separate: **No automatic renewal** means no renewal profile is assigned to
that management period. It does not mean that the certificate is absent.

**Stop managing** ends the selected registration's current management period
and cancels unclaimed automation. An already-running operation may finish.
It does not delete the certificate, remove installed copies, revoke it, or
stop independent location observations. Remove an endpoint monitor separately
if you want its checks to stop.

**Start managing again** opens a new period for the same registration and
certificate identity. Choose **Track without automatic renewal** or explicitly
select a renewal profile; old jobs and settings are not restored. The prior
period remains in the audit history. This is another management period, not
another certificate. A deleted endpoint must be recreated through endpoint
monitoring rather than restarted from its historical registration.

**Replace management (API and AD CS wizard).** `POST .../certops/sources/{managedCertificateId}/replace-management`
ends the open period and starts the new one in one transaction. When the
certificate already has an open period (for example after an automatic
renewal rotated it), pass that period's id as `periodId`. Without it, or with
an ended period's id, the call fails with `409 CERTOPS_MANAGEMENT_ALREADY_OPEN`
and nothing changes. The body says what is managing the certificate and gives
`reason` (`period_id_required` or `period_id_stale`) and `currentPeriod`
(`periodId`, `startedAt`, `managementMode`, `renewalProfile`, `source`), so
the caller can retry with that `periodId`. A `periodId` that belongs to another
certificate returns `409 CERTOPS_MANAGEMENT_PERIOD_MISMATCH` with the same
`currentPeriod` for the requested certificate; an unknown id or one from
another workspace returns `404` and discloses nothing. The AD CS profile wizard
shows this message and offers a **Replace the current management with this
profile** button that retries with the named period.

The default table shows current registrations and the latest stopped
registrations that can be restarted. **Show ended periods** reveals older
periods, deleted registrations, and previous certificate associations. Their
history is preserved even when hidden. A registration that has rotated to a
different fingerprint cannot restart the old certificate from this view.

For a confirmed Windows dependency, open the Store registration's **Renewal
settings** in certificate details and choose its Store profile. With a qualified
owning agent, enable **Update after renewal** for each intended IIS binding.
Discovery grants no permission. Set consent again after replacing the Store
management period. Use **Start managing again** for eligible stopped
registrations. Follow the [AD CS handover steps](./agent/adcs.md) if the IIS
registration already has its own renewal profile.

## Revocation check

This section answers **“Has the issuing CA revoked this certificate?”** When
there is no current result, it shows the cause and the next action. Managers can
select **Review addresses** to see the CRL and OCSP addresses that each agent
found, then prepare the agent setting that approves or removes them. Follow
[Approve origins](agent/configuration/trust.md#approve-origins) to apply it.
Viewers see the result without the addresses.

## Lifecycle is separate

An agent can report a certificate or its issuing CA as revoked. That security
observation does not retire the certificate from management; replace it and
investigate affected locations. A stale or unavailable check can show the last
verified revocation. An updated agent identifies a revoked intermediate by its
certificate fingerprint, so the CA and affected certificates show distinct
statuses. Root trust anchors are not revocation-checked. Separately,
**Mark revoked** or **Decommission** retires the selected fingerprint in
TokenTimer, closes its current management periods and can cancel queued jobs;
it does not contact the CA. To revoke the certificate today, contact the
issuing CA directly.
Rediscovery preserves the recorded retirement.
When a checker is re-added for the same certificate and existing asset, an
unambiguous matching retired certificate record is reused. The certificate
stays retired and its management period stays closed.

To restore a decommissioned certificate, select **Decommissioned**, choose
**Change lifecycle** on its row, then confirm the fingerprint and provide a
reason in **Restore certificate**. The
reason appears in audit history. Use **Start managing** separately to reopen
management under the ordinary quota. Previously suppressed alerts remain in
history, and revoked certificates stay retired.

## Request revocation at the CA

This planned option is for **self-hosted Core only**. The packaged agent does
not offer it yet. Once available, **CA revocation** will appear for file certificates whose
[Certbot account is mapped](agent/configuration/trust.md#revoke-at-the-issuing-ca).

1. As a workspace admin or manager, select **Request CA revocation**, choose a
   reason and confirm. A revocation cannot be undone and installs no replacement.
2. With **Job approval** on, another authorized operator approves the request in
   **Jobs**.
3. Follow **CA response**, then **Confirmed revocation**. An accepted request is
   not yet proof: only the published OCSP or CRL status confirms it. Viewers see
   this section without the CA address, agent and deployment names.

| Status | What to do |
|--------|------------|
| The CA outcome is unknown | A missing reply or HTTP 429 leaves the result uncertain. TokenTimer does not resend the request. Wait for the checks or select **Check status now**. |
| The checking period ended | Ask the CA for the status. If the certificate is not revoked, revoke it directly with the CA: TokenTimer cannot send another request for it. Then select **Check status now**. |
| The CA rejected it, or it was not sent | Correct the cause, then make a new request. |
| Cleared | A policy or permission changed. The requester selects **Confirm again**. |

## Renewal identities and the linked token

The linked token is the asset row used for expiry alerts, Notes, and contact
routing. The certificate identity is the exact public certificate, identified
by its SHA-256 fingerprint. A renewal creates a new fingerprint even when the
name or private key stays the same.

For example, an agent renews certificate A to B. Its management source moves
to B, and the linked token receives B's expiry and public certificate details
while retaining its Notes and contact routing. A remains in certificate and
management history. Those historical identities alone do not create extra
current sources. However, another linked import or discovery source may still
point to A; the token can then reference several different fingerprints.

The token has one expiry date. Check each certificate's own validity and
locations in Certificate Management when different fingerprints share it.

## Retiring a certificate from a shared token

1. Open **Retire** on the token in the asset inventory. When different
   fingerprints are linked, choose **Certificate to retire** using its expiry
   and fingerprint. Sources with the same fingerprint appear as one choice.
2. Choose **Mark revoked** or **Decommission** and enter a reason. Decommission
   also requires the visibility acknowledgment; confirmed service use still
   blocks it.
3. Verify the selected certificate's lifecycle in Certificate Management.
   Other fingerprints keep their status. The token remains active, with expiry
   alerts enabled, while another linked fingerprint is independently active.
   Retiring the final active fingerprint updates the token's lifecycle and
   suppresses its expiry alerts.

**Earlier versions:** if the token action is disabled or reports multiple
certificate identities, open Certificate Management, select the exact
fingerprint, and use **Change lifecycle** there. Token details never choose a
different fingerprint automatically.

Ordinary renewal of a revoked or decommissioned fingerprint is blocked.
Rediscovery of that same fingerprint preserves retirement. A replacement
certificate with a new fingerprint can be accepted for the same source and
update the same token to active with its replacement details; later renewals
update it again. The retired fingerprint stays retired in history.

## Retained certificate details

Stopping management keeps the certificate's linked token details and Notes.
The details view uses public fields saved for that exact fingerprint; a source
rotating to another certificate cannot replace those historical fields. If the
original token is deleted, transferred to another workspace, or now describes a
different certificate, the retained details are read-only. Historical fields
that cannot be verified during upgrade are shown as unavailable rather than
guessed from the current source.

When enrollment reaches its managed-certificate limit, valid agent observations
are retained as unmanaged certificates with their separate locations. Replayed
evidence does not refresh presence. Later enrollment joins the same identity.

## CSR action

**Add new CSR** starts the operator-supplied public CSR workflow for a
certificate. It does not generate a private key or a CSR in the browser.
Cloud uses this same single action as Core and Enterprise; there is no second
**New CSR** button. TokenTimer never accepts private-key material.
