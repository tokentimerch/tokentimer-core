"use strict";
// Every product read/write goes through HTTP. No pg, SQL, internal service
// imports, fabricated agent receipts, clock manipulation or state-row updates.
const fs = require("node:fs"),
  path = require("node:path"),
  assert = require("node:assert/strict"),
  crypto = require("node:crypto");
const root = path.resolve(
  process.env.TT_WILDCARD_UX_OUTPUT ||
    path.resolve(__dirname, "../../../.scratch/wildcard-ux"),
);
fs.mkdirSync(root, { recursive: true });
const qualification = require("./qualification.cjs");
const ca = require("./operator-ca.cjs");
const gate = process.env.CERTOPS_DISTRIBUTION_QUALIFICATION === "1"
  ? qualification.createGate({root,candidateSha:process.env.TT_UX_CORE_COMMIT,mode:process.env.TT_UX_CERTIFICATE_MODE || "san"}) : null;
const file = root + "/journey-state.json",
  state = fs.existsSync(file)
    ? JSON.parse(fs.readFileSync(file))
    : { runId: crypto.randomUUID(), completed: [], checks: [] };
const base = "http://127.0.0.1:" + (process.env.TT_UX_WEB_PORT || "58801"),
  controlBase = "http://127.0.0.1:" + (process.env.TT_UX_CONTROL_PORT || "58805"),
  mailBase = "http://127.0.0.1:" + (process.env.TT_UX_MAIL_PORT || "58803"),
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
state.certificateMode ||= process.env.TT_UX_CERTIFICATE_MODE || "san";
state.coreCommit ||= process.env.TT_UX_CORE_COMMIT || null;
state.materialProvider ||= process.env.TT_UX_MATERIAL_PROVIDER || "vault-kv2";
assert.equal(state.caMode ?? ca.mode, ca.mode, "Lab CA changed since the journey began");
state.caMode = ca.mode;
const certificateSans = state.certificateMode === "wildcard"
  ? ["*.wildcard.test", "wildcard.test"]
  : state.certificateMode === "ordinary" ? ["nginx.wildcard.test"]
  : ["nginx.wildcard.test", "haproxy.wildcard.test"];
const save = () =>
  fs.writeFileSync(file, JSON.stringify(state, null, 2) + "\n", {
    mode: 0o600,
  });
function check(name, details = {}) {
  if (!state.checks.some((c) => c.name === name))
    state.checks.push({ name, passed: true, ...details });
  save();
  console.log("PASS " + name);
}
async function wait(label, fn, ms = 120000) {
  const until = Date.now() + ms;
  let last;
  while (Date.now() < until) {
    last = await fn();
    if (last) return last;
    await sleep(1000);
  }
  throw new Error("Timeout " + label);
}
class User {
  constructor(name) {
    this.name = name;
    this.sessionFile = root + "/session-" + name + ".json";
    const stored = fs.existsSync(this.sessionFile)
      ? JSON.parse(fs.readFileSync(this.sessionFile))
      : {};
    this.jar = new Map(stored.jar || []);
    this.csrf = stored.csrf || null;
  }
  saveSession() {
    fs.writeFileSync(this.sessionFile, JSON.stringify({
      jar: [...this.jar], csrf: this.csrf,
    }), { mode: 0o600 });
  }
  async request(route, method = "GET", body, expected = 200, headers = {}) {
    if (method !== "GET" && !this.csrf)
      this.csrf = (await this.request("/api/csrf-token")).csrfToken;
    let r;
    for (let attempt = 0; ; attempt++) {
      try {
        r = await fetch(base + route, {
      method,
      redirect: "manual",
      signal: AbortSignal.timeout(12000),
      headers: {
        Cookie: [...this.jar].map(([k, v]) => k + "=" + v).join("; "),
        "Content-Type": "application/json",
        ...(this.csrf ? { "x-csrf-token": this.csrf } : {}),
        ...headers,
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        });
        break;
      } catch (error) {
        // Re-read public state after a bounded local transport interruption.
        // Mutations must retain their original ambiguous-response behavior.
        if (method !== "GET" || attempt >= 2) throw error;
        state.readTransportRetries = (state.readTransportRetries || 0) + 1;
        console.log("RETRY public GET after a lab transport interruption");
        await sleep(500);
      }
    }
    for (const cookie of r.headers.getSetCookie()) {
      const pair = cookie.split(";")[0],
        i = pair.indexOf("=");
      this.jar.set(pair.slice(0, i), pair.slice(i + 1));
    }
    this.saveSession();
    const raw = await r.text();
    let data;
    try {
      data = JSON.parse(raw);
    } catch {
      data = { text: raw.slice(0, 100) };
    }
    // Do not log request/response bodies or authentication headers.
    fs.appendFileSync(
      root + "/http-transcript.jsonl",
      JSON.stringify({
        at: new Date().toISOString(),
        actor: this.name,
        method,
        route: route.replace(/verify-email\/.+/, "verify-email/[redacted]"),
        status: r.status,
        code: data.code || null,
      }) + "\n",
    );
    assert.ok(
      [].concat(expected).includes(r.status),
      `${this.name} ${method} ${route}: ${r.status} ${JSON.stringify(data)}`,
    );
    return data;
  }
  async login(email, password) {
    if (this.jar.size) {
      const session = await this.request("/api/session");
      if (session.loggedIn && session.user?.email === email) {
        this.csrf = (await this.request("/api/csrf-token")).csrfToken;
        this.saveSession();
        return;
      }
    }
    await this.request("/auth/login", "POST", { email, password });
    this.csrf = null;
    this.csrf = (await this.request("/api/csrf-token")).csrfToken;
    this.saveSession();
  }
}
const owner = new User("owner"),
  approver = new User("approver");
async function customer(action, name = "issuer", extra = {}) {
  const r = await fetch(controlBase, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...(process.env.TT_UX_CONTROL_TOKEN ? {Authorization: `Bearer ${process.env.TT_UX_CONTROL_TOKEN}`} : {}) },
    body: JSON.stringify({ action, name, ...extra }),
    signal: AbortSignal.timeout(20000),
  });
  const body = await r.json();
  assert.equal(r.status, 200, JSON.stringify(body));
  return body;
}
async function emailToken(email, type) {
  return wait(
    "captured " + type + " email",
    async () => {
      const list = await fetch(mailBase + "/api/v1/messages").then(
        (r) => r.json(),
      );
      for (const m of list.messages || []) {
        if (!(m.To || []).some((to) => to.Address === email)) continue;
        const message = await fetch(
          mailBase + "/api/v1/message/" + m.ID,
        ).then((r) => r.json());
        const text = (message.Text || "") + " " + (message.HTML || "");
        const match =
          type === "invite"
            ? text.match(/[?&]token=([a-f0-9]+)/)
            : text.match(/\/auth\/verify-email\/([A-Za-z0-9_-]+)/);
        if (match) return match[1];
      }
    },
    30000,
  );
}
const api = () => "/api/v1/workspaces/" + state.workspaceId + "/certops";
const group = () => api() + "/distribution-groups/" + state.groupId;
const job = async (id) => (await owner.request(api() + "/jobs/" + id)).job;
async function terminal(id, expected = "succeeded") {
  return wait(
    "job " + id,
    async () => {
      const j = await job(id);
      if (
        [
          "succeeded",
          "failed",
          "blocked",
          "rejected",
          "cancelled",
          "orphaned_unknown_effect",
        ].includes(j.status)
      ) {
        assert.ok([].concat(expected).includes(j.status), JSON.stringify(j));
        return j;
      }
    },
    180000,
  );
}
async function createJob(key, operation = "renew", payload = {}) {
  return (
    await owner.request(
      api() + "/jobs",
      "POST",
      {
        operation,
        ...(operation === "renew"
          ? {
              subjectType: "managed_certificate",
              subjectId: state.certificateId,
            }
          : {}),
        ...(operation === "issue"
          ? { assignedAgentId: state.agents.issuer.id }
          : {}),
        requiresApproval: true,
        idempotencyKey: state.runId + "-" + key,
        payload,
      },
      201,
    )
  ).job;
}
async function approve(id) {
  if ((await job(id)).status === "pending_approval")
    await approver.request(api() + "/jobs/" + id + "/approve", "POST", {
      reason: "Isolated UX lab approval",
    });
}
const versions = async () =>
  (await owner.request(group() + "/versions")).versions;
const matrix = async () =>
  (await owner.request(group() + "/consumers")).consumers;
async function rollout(
  key,
  version = state.versionId,
  extra = {},
  expected = 201,
) {
  return owner.request(
    group() + "/rollouts",
    "POST",
    { materialVersionId: version, maxParallel: 1, requiresApproval: true, ...extra },
    expected,
    { "Idempotency-Key": state.runId + "-" + key },
  );
}
async function converge(ids = state.bindings.map((b) => b.id)) {
  return wait(
    "consumer convergence",
    async () => {
      const rows = await matrix();
      return ids.every(
        (id) => rows.find((row) => row.binding_id === id)?.converged === true,
      )
        ? rows
        : false;
    },
    180000,
  );
}
async function step(name, fn) {
  if (state.completed.includes(name)) return;
  console.log("RUN " + name);
  if (gate) await gate.scenario("distribution-"+name, fn, {evidenceLevel:"e2e"});
  else await fn();
  state.completed.push(name);
  save();
}
async function setup() {
  if (!state.workspaceId) {
    const w = await owner.request(
      "/api/v1/workspaces",
      "POST",
      { name: "Shared Certificate UX Lab " + state.runId.slice(0, 8) },
      201,
    );
    state.workspaceId = w.id || w.workspace?.id;
    assert.ok(state.workspaceId);
    save();
  }
  if (!state.approverEmail) {
    state.approverEmail =
      "approver-" + state.runId.slice(0, 8) + "@wildcard.test";
    save();
  }
  if (!state.approverCreated) {
    await owner.request(
      "/api/v1/workspaces/" + state.workspaceId + "/members",
      "POST",
      { email: state.approverEmail, role: "workspace_manager" },
      201,
    );
    const invite = await emailToken(state.approverEmail, "invite");
    await approver.request(
      "/auth/register",
      "POST",
      {
        token: invite,
        email: state.approverEmail,
        password: "LabApprover-2026!Only",
        first_name: "Lab",
        last_name: "Approver",
      },
      201,
    );
    state.approverCreated = true;
    save();
  }
  if (!state.approverRegistered) {
    const verification = await emailToken(state.approverEmail, "verify");
    await approver.request(
      "/auth/verify-email/" + verification,
      "GET",
      undefined,
      302,
    );
    state.approverRegistered = true;
    save();
  }
  await approver.login(state.approverEmail, "LabApprover-2026!Only");
  state.agents ||= {};
  state.consumerBindingIds ||= {
    nginx: crypto.randomUUID(),
    haproxy: crypto.randomUUID(),
  };
  save();
  const rsaService = process.env.TT_UX_RSA_SERVICE === "1";
  for (const name of rsaService ? ["issuer"] : ["issuer", "nginx", "haproxy"]) {
    if (state.agents[name]) continue;
    const boot = await owner.request(
      api() + "/agent-bootstrap-tokens",
      "POST",
      {
        name: "UX " + name,
        expiresAt: new Date(Date.now() + 3600000).toISOString(),
      },
      201,
    );
    await customer("enroll", name, {
      token: boot.plaintextToken,
      ...(name === "issuer"
        ? {}
        : { selectors: [state.consumerBindingIds[name]] }),
    });
    const facts = await wait(
      "enrolled " + name,
      async () => {
        const f = await customer("facts", name);
        return f.wireId ? f : false;
      },
      30000,
    );
    const enrolled = (await owner.request(api() + "/agents")).items.find(
      (a) => a.agentId === facts.wireId,
    );
    assert.ok(enrolled);
    state.agents[name] = enrolled;
    save();
    await customer("stop", name);
    if (process.env.TT_UX_PACKAGE_ACCEPTANCE === "1") {
      await customer("prepare-signed-dry-run", name);
      const preview = await owner.request(api() + "/jobs", "POST", {
        operation: "noop", mode: "dry_run", assignedAgentId: enrolled.id, requiresApproval: true,
      }, 201);
      assert.equal(preview.job.payload.mode, "dry_run", "The public API must persist the requested preview mode");
      await approve(preview.job.id);
      await wait("signed package dry run " + name, async () => {
        const row = await job(preview.job.id);
        assert.ok(!["failed", "rejected", "cancelled", "succeeded"].includes(row.status));
        return row.status === "dry_run_complete";
      });
      await customer("stop", name);
    }
  }
  check(
    rsaService ? "owner and independent approver registered, issuer enrolled" :
      "normal admin bootstrap, email invitation/verification and three enrolled agents",
  );
}
async function preparePublication() {
  if (!state.issueJob) {
    const j = await createJob("issue", "issue", {
      target: { type: "domain", reference: certificateSans[0] },
      sans: certificateSans,
      caEndpoint: ca.caEndpoint,
      commandRef: "certbot",
      dnsProvider: ca.dnsProvider,
      dnsZone: "wildcard.test",
      keyAlgorithm: process.env.TT_UX_RSA_SERVICE === "1" ? "rsa" : "ecdsa",
      keySize: process.env.TT_UX_RSA_SERVICE === "1" ? 2048 : 256,
      keyRotation: true,
      publicationDestination: {
        type: state.materialProvider,
        materialStoreRef: "customer",
        issuanceProfileRef: "wildcard",
        profileRevision: 1,
      },
    });
    state.issueJob = j.id;
    state.certificateId = j.subjectId;
    state.groupId = j.payload.publication.groupId;
    save();
  }
  if (!state.publicationPrepared) {
    await customer("configure", "issuer", {
      workspaceId: state.workspaceId,
      groupId: state.groupId,
    });
    await customer("start");
    state.publicationPrepared = true;
    save();
  }
}
async function publish() {
  await preparePublication();
  if (gate) await customer("revoke-material-token");
  if ((await job(state.issueJob)).status === "pending_approval")
    await approve(state.issueJob);
  if (gate) {
    await terminal(state.issueJob,["failed","orphaned_unknown_effect"]);
    await customer("rotate-material-token");
    await owner.request(api()+"/distribution-jobs/"+state.issueJob+"/retry","POST",{});
    check("revoked customer-local Vault credential fails closed; original publication recovers after rotation");
  }
  const j = await terminal(state.issueJob);
    assert.equal(j.operation, "issue", "Initial publication must exercise issuance, not renewal");
    assert.equal(j.status, "succeeded");
    check("initial issue publishes successfully through signed agent dispatch", { jobId: j.id });
  state.versionId = j.payload.publication.materialVersionId;
  state.firstFacts = await customer("facts", "issuer", {
    certificateId: state.certificateId,
  });
  save();
  assert.equal(state.firstFacts.orders.length, 1);
  assert.equal(state.firstFacts.canonicalMode, "600");
  assert.equal(state.firstFacts.defaultKeyExists, false);
  check(
    "signed enrolled issuer: real DNS-01 order, Vault publication and custom canonical key",
    { jobId: j.id, versionId: state.versionId },
  );
  const detail = await owner.request(
    api() + "/certificates/" + state.certificateId,
  );
  assert.ok(detail.certificate.profileId);
  assert.equal(detail.certificate.renewal.state, "auto");
  assert.deepEqual([...detail.certificate.subjectAltNames].sort(), [...certificateSans].sort());
  const repairRoute =
    api() + "/certificates/" + state.certificateId + "/renewal-profile/repair";
  const repair = await owner.request(repairRoute, "POST", {});
  assert.equal(repair.created, false);
  assert.equal(repair.profileId, detail.certificate.profileId);
  const managerRepair = await approver.request(repairRoute, "POST", {});
  assert.equal(managerRepair.created, false);
  assert.equal(managerRepair.profileId, detail.certificate.profileId);
  const managerSession = await approver.request("/api/session");
  const memberRoute =
    "/api/v1/workspaces/" + state.workspaceId + "/members/" + managerSession.user.id;
  await owner.request(memberRoute, "PATCH", { role: "viewer" });
  try {
    await approver.request(repairRoute, "POST", {}, 403);
  } finally {
    await owner.request(memberRoute, "PATCH", { role: "workspace_manager" });
  }
  await owner.request(repairRoute, "POST", { keyRotation: false }, 422);
  check(
    "SAN-only publication configures renewal; owner and manager repair preserve the profile, viewers are denied and input stays constrained",
  );
}
async function bindings({ beforeStart } = {}) {
  state.bindings ||= ["nginx", "haproxy"].map((name, wave) => ({
    name,
    id: state.consumerBindingIds[name],
    body: {
      agentId: state.agents[name].id,
      deploymentProfileRef: name,
      profileRevision: 1,
      required: true,
      wave,
      verificationPolicy: "trust",
      freshnessSeconds: 3600,
      state: "active",
    },
  }));
  save();
  for (const b of state.bindings) {
    const row = await owner.request(
      group() + "/consumers/" + b.id,
      "PUT",
      b.body,
    );
    assert.equal(row.authorization_revision, 1);
    await customer("configure", b.name, {
      workspaceId: state.workspaceId,
      groupId: state.groupId,
      bindingId: b.id,
    });
    await beforeStart?.(b.name);
    await customer("start", b.name);
  }
  const r = await rollout("initial");
  state.rolloutJob = r.id;
  save();
  assert.equal((await rollout("initial")).id, r.id);
  for (const b of state.bindings) {
    const rows = await Promise.all(
      Array.from({ length: 3 }, () =>
        owner.request(group() + "/consumers/" + b.id, "PUT", b.body),
      ),
    );
    assert.ok(rows.every((row) => row.authorization_revision === 1));
  }
  check("concurrent unchanged PUTs and idempotent request before approval");
  await approve(r.id);
  await terminal(r.id);
  assert.equal((await rollout("initial")).id, r.id);
  const rows = await converge();
  const served = await Promise.all(["nginx", "haproxy"].map(name => customer("facts", name)));
  assert.equal(served[0].certificate.fingerprint256, served[1].certificate.fingerprint256);
  if (state.certificateMode === "san") {
    assert.ok(served.every(f => !f.certificate.subjectAltName.includes("*")));
    check("one ordinary SAN certificate, with no wildcard, is served by both destinations");
  }
  state.firstMatrix = rows;
  save();
  assert.equal((await rollout("initial")).id, r.id);
  await rollout("initial", state.versionId, { maxParallel: 2 }, 409);
  check(
    "actual outbox expansion, two served/trusted TLS consumers and replay after completion",
    { approvalJobId: r.id },
  );
  for (const b of state.bindings)
    await owner.request(group() + "/consumers/" + b.id, "PUT", b.body);
  assert.ok(
    (await matrix())
      .filter((row) => state.bindings.some((b) => b.id === row.binding_id))
      .every((row) => row.converged),
  );
  check("unchanged PUTs preserve deployed proof and convergence");
  const extraId = crypto.randomUUID(),
    extraBody = {
      ...state.bindings[0].body,
      deploymentProfileRef: "extra-membership-check",
      required: false,
      state: "active",
    };
  await owner.request(group() + "/consumers/" + extraId, "PUT", extraBody);
  assert.equal((await rollout("initial")).id, r.id);
  await owner.request(group() + "/consumers/" + extraId, "PUT", {
    ...extraBody,
    state: "removed",
  });
  check("request replay after consumer membership changes");
}
async function recovery() {
  if (!state.rejectedJob) {
    const rejected = await createJob("rejected");
    state.rejectedJob = rejected.id;
    save();
    await approver.request(api() + "/jobs/" + rejected.id + "/reject", "POST", {
      reason: "Correct local issuer settings",
    });
  }
  const rejectedVersion = (await versions()).find(
    (v) => v.publishing_job_id === state.rejectedJob,
  );
  assert.equal(rejectedVersion.state, "failed");
  assert.equal(
    rejectedVersion.allocation_release_reason,
    "rejected_before_execution",
  );
  if (!state.rotationJob) {
    const rotated = await createJob("corrected-rotation");
    state.rotationJob = rotated.id;
    save();
  }
  check(
    "reject unclaimed renewal, retained history and corrected same-group allocation",
  );
  if ((await job(state.rotationJob)).status === "pending_approval") {
    await customer("fault");
    await approve(state.rotationJob);
  }
  await terminal(state.rotationJob, ["failed", "orphaned_unknown_effect"]);
  await customer("stop");
  const before = await customer("facts", "issuer", {
    certificateId: state.certificateId,
  });
  assert.equal(before.fault.droppedWrites, 1);
  assert.equal(before.orders.length, 2);
  assert.equal(
    before.canonicalPublicKeySha256,
    state.firstFacts.canonicalPublicKeySha256,
  );
  await owner.request(
    api() + "/jobs",
    "POST",
    {
      operation: "renew",
      subjectType: "managed_certificate",
      subjectId: state.certificateId,
      assignedAgentId: state.agents.issuer.id,
      requiresApproval: true,
      idempotencyKey: state.runId + "-must-stay-fenced",
      payload: {},
    },
    409,
  );
  check(
    "lost Vault write/read responses leave old key and block fresh issuance",
  );
  const blockedTransfer = await transferInventory(409);
  assert.equal(blockedTransfer.code, "CERTOPS_DISTRIBUTION_TRANSFER_RECONCILIATION_REQUIRED");
  assert.ok((await versions()).some(v => v.id === state.versionId));
  check("workspace transfer returns actionable 409 while a real Vault publication has uncertain effects");
  await customer("clear-fault");
  await owner.request(
    api() + "/distribution-jobs/" + state.rotationJob + "/retry",
    "POST",
    {},
  );
  await customer("start");
  await terminal(state.rotationJob);
  const rotated = await customer("facts", "issuer", {
    certificateId: state.certificateId,
  });
  assert.equal(rotated.orders.length, 2);
  assert.notEqual(
    rotated.canonicalPublicKeySha256,
    before.canonicalPublicKeySha256,
  );
  assert.equal(rotated.canonicalMode, "600");
  assert.equal(rotated.defaultKeyExists, false);
  state.rotatedFacts = rotated;
  save();
  check(
    "operator retries original job: recovery promotes rotated custom key without another order",
  );
  const recovered = await job(state.rotationJob);
  assert.equal(recovered.needsOperatorReconciliation, false);
  assert.equal(recovered.reconciliationReason, null);
  check("validated publication recovery clears its stale reconciliation fence");
  if (!state.reuseJob) {
    const certificate = await owner.request(
      api() + "/certificates/" + state.certificateId,
    );
    const profileId = certificate.certificate?.profileId;
    assert.ok(
      profileId,
      "issued certificate must expose its derived renewal profile",
    );
    await owner.request(api() + "/profiles/" + profileId, "PATCH", {
      renewalProfile: { keyRotationPolicy: { rotateOnRenew: false } },
    });
    await owner.request(
      api() +
        "/certificates/" +
        state.certificateId +
        "/renewal-profile/repair",
      "POST",
      {},
    );
    const preserved = await owner.request(api() + "/profiles/" + profileId);
    assert.equal(
      preserved.renewalProfile.keyRotationPolicy.rotateOnRenew,
      false,
    );
    const reuse = await createJob("reuse");
    state.reuseJob = reuse.id;
    save();
  }
  await approve(state.reuseJob);
  const reuse = await terminal(state.reuseJob);
  const after = await customer("facts", "issuer", {
    certificateId: state.certificateId,
  });
  assert.equal(after.orders.length, 3);
  assert.equal(
    after.orders.at(-1).publicKeySha256,
    rotated.canonicalPublicKeySha256,
  );
  state.renewedVersionId = reuse.payload.publication.materialVersionId;
  save();
  check(
    "next real ACME CSR reuses the recovered rotated key in custom directory",
  );
  await customer("stop", "haproxy");
  const renewed = await rollout("renewed", state.renewedVersionId);
  await approve(renewed.id);
  await terminal(renewed.id);
  await wait("canary current, offline consumer stale", async () => {
    const m = await matrix();
    return (
      m.find((r) => r.binding_id === state.bindings[0].id)
        ?.observed_material_version_id === state.renewedVersionId &&
      m.find((r) => r.binding_id === state.bindings[1].id)
        ?.observed_material_version_id === state.versionId
    );
  });
  check("renewed source never implies an offline consumer is current");
  await customer("start", "haproxy");
  await converge();
  check(
    "offline consumer catches up through signed pinned deployment without a fourth ACME order",
  );
}
async function deploymentRecovery() {
  const binding = state.bindings.find(b => b.name === "nginx");
  await customer("fail-reload", "nginx");
  const approval = await rollout("deployment-recovery", state.renewedVersionId || state.versionId);
  await approve(approval.id);
  await terminal(approval.id);
  const uncertain = await wait("uncertain consumer deployment", async () => {
    const row = (await matrix()).find(r => r.binding_id === binding.id);
    if (row?.latest_deployment?.stage !== "orphaned_unknown_effect") return false;
    const candidate = await job(row.latest_deployment.jobId);
    return candidate.payload.materialDeployment.generation === approval.payload.distributionRollout.generation
      ? candidate : false;
  });
  assert.equal(uncertain.needsOperatorReconciliation, true);
  if (gate) await require("./browser.cjs").inspect({state,owner,base,matrix,root,label:"reconciliation-required"});
  const blocked = await transferInventory(409);
  assert.equal(blocked.code, "CERTOPS_DISTRIBUTION_TRANSFER_RECONCILIATION_REQUIRED");
  await customer("repair-reload", "nginx");
  const proof = await customer("reconcile-binding", "nginx", { bindingId: binding.id });
  assert.equal(proof.reconciled, true);
  assert.equal((await job(uncertain.id)).needsOperatorReconciliation, true,
    "local reconciliation must not clear the server fence on its own");
  await owner.request(api() + "/distribution-jobs/" + uncertain.id + "/retry", "POST", {});
  await owner.request(group() + "/rollouts/" + uncertain.payload.materialDeployment.rolloutId + "/state",
    "POST", { state: "deploying" });
  await customer("start", "nginx");
  const recovered = await terminal(uncertain.id);
  assert.equal(recovered.needsOperatorReconciliation, false);
  assert.equal(recovered.reconciliationReason, null);
  await converge();
  state.recoveredDeploymentJobId = recovered.id;
  save();
  check("real reload failure, local read-only reconciliation and signed retry clear only the verified current deployment fence");
}
async function authorization() {
  const b = state.bindings[0],
    pending = await rollout("revision-fence", state.renewedVersionId, {
      verificationOnly: true,
    });
  const changed = await owner.request(group() + "/consumers/" + b.id, "PUT", {
    ...b.body,
    freshnessSeconds: 1800,
  });
  assert.equal(changed.authorization_revision, 2);
  const same = await owner.request(group() + "/consumers/" + b.id, "PUT", {
    ...b.body,
    freshnessSeconds: 1800,
  });
  assert.equal(same.authorization_revision, 2);
  assert.equal(
    (await matrix()).find((r) => r.binding_id === b.id).converged,
    false,
  );
  assert.equal(
    (
      await rollout("revision-fence", state.renewedVersionId, {
        verificationOnly: true,
      })
    ).id,
    pending.id,
  );
  if (gate) {
    await approve(pending.id);
    const stale = await terminal(pending.id, "failed");
    assert.equal(stale.errorCode, "CERTOPS_ROLLOUT_APPROVAL_STALE");
  } else {
    await approver.request(api() + "/jobs/" + pending.id + "/reject", "POST", {
      reason: "Binding authorization changed; request a fresh reviewed rollout",
    });
  }
  b.body.freshnessSeconds = 1800;
  save();
  check(
    "real binding change advances revision, invalidates proof and preserves original request identity",
  );
  const other = await approver.request(
    "/api/v1/workspaces",
    "POST",
    { name: "Isolated other tenant " + state.runId.slice(0, 8) },
    201,
  );
  state.otherWorkspaceId = other.id || other.workspace?.id;
  save();
  await owner.request(
    "/api/v1/workspaces/" +
      state.otherWorkspaceId +
      "/certops/distribution-groups/" +
      state.groupId +
      "/versions",
    "GET",
    undefined,
    [403, 404],
  );
  check("cross-tenant public API access denied");
  // Update customer-local policy after the genuine operator authorization change.
  await customer("configure", "nginx", {
    workspaceId: state.workspaceId,
    groupId: state.groupId,
    bindingId: b.id,
    authorizationRevision: 2,
  });
  await customer("start", "nginx");
  const repaired = await rollout("revision-approved", state.renewedVersionId);
  await approve(repaired.id);
  await terminal(repaired.id);
  await converge();
  check("reviewed local policy revision and new approval restore convergence");
}
async function rejection() {
  if (!state.rejectedIssue) {
    const pending = await createJob("reject-issue", "issue", {
      target: { type: "domain", reference: certificateSans[0] },
      sans: certificateSans,
      caEndpoint: ca.caEndpoint,
      commandRef: "certbot",
      dnsProvider: ca.dnsProvider,
      dnsZone: "wildcard.test",
      keyAlgorithm: "ecdsa",
      keySize: 256,
      keyRotation: true,
      publicationDestination: {
        type: state.materialProvider,
        materialStoreRef: "customer",
        issuanceProfileRef: "rejection-only",
        profileRevision: 1,
      },
    });
    state.rejectedIssue = {
      id: pending.id,
      groupId: pending.payload.publication.groupId,
    };
    save();
  }
  if ((await job(state.rejectedIssue.id)).status === "pending_approval")
    await approver.request(
      api() + "/jobs/" + state.rejectedIssue.id + "/reject",
      "POST",
      { reason: "Reject unused publication before execution" },
    );
  await terminal(state.rejectedIssue.id, "rejected");
  const version = (
    await owner.request(
      api() +
        "/distribution-groups/" +
        state.rejectedIssue.groupId +
        "/versions",
    )
  ).versions.find((v) => v.publishing_job_id === state.rejectedIssue.id);
  assert.equal(version.state, "failed");
  assert.equal(version.allocation_release_reason, "rejected_before_execution");
  check(
    "public rejection releases never-claimed publication allocation and retains history",
  );
}
async function validation() {
  const before = (await owner.request(api() + "/jobs")).items.map(j => j.id).sort();
  for (const materialVersionId of [undefined, null, 42, [], "invalid-version"]) {
    const response = await owner.request(group() + "/rollouts", "POST",
      { materialVersionId, maxParallel: 1 }, 422,
      { "Idempotency-Key": state.runId + "-invalid-" + String(materialVersionId) });
    assert.equal(response.code, "CERTOPS_MATERIAL_CONTRACT_INVALID");
  }
  for (const [route, method, body] of [
    [api() + "/distribution-groups/invalid/versions", "GET"],
    [api() + "/distribution-groups/invalid/consumers", "GET"],
    [group() + "/consumers/invalid", "PUT", state.bindings[0].body],
    [api() + "/distribution-jobs/invalid/retry", "POST", {}],
  ]) {
    const response = await owner.request(route, method, body, 422);
    assert.equal(response.code, "CERTOPS_MATERIAL_CONTRACT_INVALID");
  }
  assert.deepEqual((await owner.request(api() + "/jobs")).items.map(j => j.id).sort(), before);
  check("nine malformed distribution requests return 422 and create no jobs");
}
async function scanner() {
  const prefix = state.workspaceId + "/" + state.groupId + "/bundles/";
  const before = (await customer("scanner-requests")).requests.length;
  for (const pathPrefix of [
    prefix + state.versionId,
    prefix.replace("bundles/", "%62undles/") + state.versionId,
    prefix.replace("bundles/", "%2562undles/") + state.versionId,
    prefix.replace("bundles/", "bundles//") + state.versionId,
    prefix + state.versionId + "?version=1",
  ]) {
    const result = await owner.request("/api/v1/integrations/vault/scan", "POST", {
      workspace_id: state.workspaceId,
      address: "http://customers:18020",
      token: "ux-lab-only-vault-token",
      include: { kv: true, pki: false },
      mounts: ["secret/"],
      pathPrefix,
    });
    assert.deepEqual(result.items, []);
    assert.equal(result.summary.length, 1, "The scanner must select the real KV v2 mount");
    assert.equal(result.summary[0].hasExcludedPaths, true);
    assert.equal(result.summary[0].complete, false);
  }
  const requests = (await customer("scanner-requests")).requests.slice(before);
  assert.ok(requests.length >= 5);
  assert.ok(requests.every(r => r.method === "GET" && r.path === "/v1/sys/mounts"),
    "The product scanner must never request a real private bundle, even with a root Vault token");
  check("real Vault scans block five raw/encoded private bundle prefixes before any object request",
    { observedRequests: requests });
}
async function transferInventory(expected = 200) {
  if (!state.transferDestinationId) {
    const workspace = await owner.request("/api/v1/workspaces", "POST",
      { name: "Shared certificate destination " + state.runId.slice(0, 8) }, 201);
    state.transferDestinationId = workspace.id || workspace.workspace?.id;
    save();
  }
  const { certificate } = await owner.request(api() + "/certificates/" + state.certificateId);
  assert.ok(certificate.tokenId, "The real publication must link its public inventory asset");
  state.inventoryTokenId = certificate.tokenId;
  save();
  return owner.request("/api/v1/workspaces/" + state.transferDestinationId + "/transfer-tokens",
    "POST", { from_workspace_id: state.workspaceId, token_ids: [certificate.tokenId] }, expected);
}
async function transfer() {
  const before = await versions();
  const result = await transferInventory();
  assert.equal(result.moved, 1);
  await verifyTransferredInventory(before);
}
async function verifyTransferredInventory(before) {
  const destination = "/api/v1/workspaces/" + state.transferDestinationId + "/certops";
  const { certificate } = await owner.request(destination + "/certificates/" + state.certificateId);
  assert.equal(certificate.tokenId, state.inventoryTokenId);
  assert.equal(certificate.profileId, null);
  assert.equal(certificate.keyReference, null);
  assert.equal(certificate.deployedAgentId, null);
  assert.notEqual(certificate.renewal.state, "auto");
  assert.match(certificate.renewal.detail, /distribution is not configured in this workspace/);
  assert.doesNotMatch(certificate.renewal.detail, /repair/i);
  const refused = await owner.request(destination + "/certificates/" + state.certificateId + "/renewal-profile/repair", "POST", {}, 404);
  assert.equal(refused.code, "CERTOPS_DISTRIBUTION_NOT_FOUND");
  check("transferred inventory reports unconfigured distribution and refuses cross-workspace publication repair");
  assert.deepEqual((await owner.request(destination + "/distribution-groups")).groups, []);
  if (before) assert.deepEqual((await versions()).map(v => v.id).sort(), before.map(v => v.id).sort());
  assert.equal((await owner.request(api() + "/distribution-groups")).groups
    .find(g => g.id === state.groupId).state, "retired");
  assert.equal((await job(state.issueJob)).status, "succeeded");
  check("public inventory transfers without a destination Vault integration; source material/job history stays put and destination management is unconfigured",
    { destinationWorkspaceId: state.transferDestinationId, tokenId: state.inventoryTokenId });
}
// Add one installed-only binding after the container operator assertions and
// before retiring the distribution group during transfer. The normal bindings
// and their independent served-TLS checks retain their original coverage.
async function observeNativeOpenBaoConsumer({ packageArtifact, customerImage, apiAddress, baoAddress }) {
  const materialVersionId = state.renewedVersionId || state.versionId;
  const selected = (await versions()).find(row => row.id === materialVersionId && row.state === "published");
  assert.ok(selected);
  const scope = { workspaceId: state.workspaceId, groupId: state.groupId, materialVersionId, providerVersion: selected.provider_version };
  const { assertHosted, prepare } = require("./azure-operator-review/native-openbao-bootstrap.cjs");
  assertHosted();
  await customer("native-openbao-prepare", "issuer", scope);
  const native = await prepare({ project: process.env.TT_UX_PROJECT, customerImage, apiAddress, baoAddress, packageArtifact,
    stage: path.join(root, "agent-package"), workspaceId: state.workspaceId });
  const findAgent = async agentId => {
    const { items } = await owner.request(api() + "/agents");
    return items.find(candidate => candidate.agentId === agentId);
  };
  const bindingId = crypto.randomUUID();
  let enrolled;
  try {
    const bootstrap = await owner.request(api() + "/agent-bootstrap-tokens", "POST",
      { name: "Disposable native OpenBao consumer", expiresAt: new Date(Date.now() + 300000).toISOString() }, 201);
    native.install(bootstrap.plaintextToken);
    enrolled = await wait("installed consumer enrolls through the public API", async () => {
      const agentId = native.readAgentId();
      return agentId && await findAgent(agentId);
    });
    const binding = { agentId: enrolled.id, deploymentProfileRef: "native-openbao", profileRevision: 1, required: true,
      wave: 2, verificationPolicy: "installed", freshnessSeconds: 3600, state: "active" };
    const created = await owner.request(group() + "/consumers/" + bindingId, "PUT", binding);
    assert.equal(created.authorization_revision, 1);
    native.configure({ agentId: enrolled.agentId, bindingId, groupId: state.groupId, sans: certificateSans });
    const deploy = await rollout("installed-openbao-consumer", materialVersionId);
    await approve(deploy.id);
    await terminal(deploy.id);
    await converge([bindingId]);
    const installed = native.verifyOutput(certificateSans[0], selected.fingerprint_sha256);
    const { beginNativeServiceObservation } = require("./azure-operator-review/final-evidence-bridge.cjs");
    const finish = await beginNativeServiceObservation({ files: native.files, readEnrolledAgent: findAgent, nodeExecutable: native.nodeExecutable });
    await native.renew();
    native.restart();
    const restarted = Date.now();
    await wait("installed consumer heartbeat after restart", async () => Date.parse((await findAgent(enrolled.agentId))?.lastSeenAt) > restarted);
    const proof = await finish();
    const verification = await rollout("verify-installed-consumer-after-restart", materialVersionId, { verificationOnly: true });
    await approve(verification.id);
    await terminal(verification.id);
    const rows = await converge([bindingId]);
    assert.ok(rows.some(row => row.binding_id === bindingId && row.observed_material_version_id === materialVersionId),
      "installed consumer did not observe the retained version");
    const provider = await customer("native-openbao-facts");
    assert.ok(provider.exactRead200 > 0 && provider.renew200 > 0, "actual provider reads and renewal required");
    return { nativeService: proof, installed, provider };
  } finally {
    try {
      if (enrolled) await owner.request(api() + "/agents/" + enrolled.id + "/retire", "POST", {});
    } finally { await native.close(); }
  }
}

async function openSession() {
  await wait(
    "API startup",
    async () => {
      try {
        return (
          (
            await fetch(base + "/api/csrf-token", {
              signal: AbortSignal.timeout(2000),
            })
          ).status === 200
        );
      } catch {
        return false;
      }
    },
    60000,
  );
  await wait("customer host startup", async () => {
    try {
      const response = await fetch(controlBase, { signal: AbortSignal.timeout(2000), headers: process.env.TT_UX_CONTROL_TOKEN ? {Authorization: `Bearer ${process.env.TT_UX_CONTROL_TOKEN}`} : {} });
      const ready = await response.json();
      return response.ok && ready.lab === "wildcard-ux" && ready.databaseAccess === false;
    } catch { return false; }
  }, 60000);
  await owner.login("owner@wildcard.test", "LabOwner-2026!Only");
  if (state.approverRegistered)
    await approver.login(state.approverEmail, "LabApprover-2026!Only");
}
async function main({ nativeOpenBao } = {}) {
  if (nativeOpenBao) {
    assert.ok(gate && process.env.TT_UX_PACKAGE_ACCEPTANCE === "1");
    assert.equal(state.materialProvider, "openbao-kv2");
    assert.equal(state.certificateMode, "ordinary");
  }
  let nativeService = null;
  if (gate) {
    assert.equal(process.argv[2] || "all", "all", "Strict qualification cannot resume or run a partial phase");
    await gate.preflight();
  }
  await openSession();
  const phase = process.argv[2] || "all";
  if (phase === "observations") {
    const material = (await versions()).find(v => v.id === (state.renewedVersionId || state.versionId));
    assert.ok(material?.fingerprint_sha256);
    const readIdentity = async () => {
      const result = await owner.request(api() + "/certificate-identities/" + material.certificate_identity_id);
      return result.certificate || result.identity || result;
    };
    const before = await readIdentity();
    state.observationInvestigation = { beforeLocations: before.locations || [], fingerprintSha256: material.fingerprint_sha256 };
    for (const name of ["nginx", "haproxy"]) {
      const proof = await customer("tls-proof", name);
      assert.equal(proof.authorized, true);
      assert.equal(proof.fingerprintSha256, material.fingerprint_sha256);
      state.observationInvestigation[name] = proof;
      await customer("enable-discovery", name);
    }
    const after = await wait("genuine filesystem discovery at both destinations", async () => {
      const identity = await readIdentity();
      const locations = identity.locations || [];
      return ["nginx", "haproxy"].every(name => locations.some(location =>
        location.source === "agent_filesystem" && location.presenceState === "confirmed_present" &&
        String(location.deploymentReference || location.sourceRef).includes("/lab/" + name + "/cert.pem"))) ? identity : false;
    });
    state.observationInvestigation.afterLocations = after.locations;
    save();
    check("trusted TLS handshakes and genuine agent discovery match the published identity at both consumers");
    return;
  }
  if (phase === "transfer-status") {
    await verifyTransferredInventory();
    return;
  }
  if (phase === "prepare-publication") {
    await preparePublication();
    assert.equal((await job(state.issueJob)).status, "pending_approval");
    check("publication prepared through the API for a different user's browser approval", { jobId: state.issueJob });
    return;
  }
  if (phase === "repair") {
    const repaired = await owner.request(
      api() +
        "/certificates/" +
        state.certificateId +
        "/renewal-profile/repair",
      "POST",
      {},
    );
    assert.ok(repaired.profileId);
    const replay = await owner.request(
      api() +
        "/certificates/" +
        state.certificateId +
        "/renewal-profile/repair",
      "POST",
      {},
    );
    assert.equal(replay.profileId, repaired.profileId);
    assert.equal(replay.created, false);
    const detail = await owner.request(
      api() + "/certificates/" + state.certificateId,
    );
    assert.equal(detail.certificate.renewal.state, "auto");
    check(
      "supported repair of existing SAN-only publication, idempotent replay and renewable UI state",
    );
    return;
  }
  if (phase === "inspect") {
    console.log(
      JSON.stringify(
        {
          certificate: await owner.request(
            api() + "/certificates/" + state.certificateId,
          ),
          issue: await job(state.issueJob),
        },
        null,
        2,
      ),
    );
    return;
  }
  if (phase === "status") {
    console.log(
      JSON.stringify(
        {
          jobs: await owner.request(api() + "/jobs"),
          consumers: await matrix(),
        },
        null,
        2,
      ),
    );
    return;
  }
  if (phase === "resume-consumer") {
    for (const row of await matrix())
      if (row.latest_deployment?.stage === "orphaned_unknown_effect") {
        const j = await job(row.latest_deployment.jobId);
        await owner.request(
          group() +
            "/rollouts/" +
            j.payload.materialDeployment.rolloutId +
            "/state",
          "POST",
          { state: "deploying" },
        );
        await owner.request(
          api() + "/distribution-jobs/" + j.id + "/retry",
          "POST",
          {},
        );
      }
    check(
      "operator repairs local service, reconciles uncertain binding and retries through API",
    );
    return;
  }
  for (const [name, fn] of Object.entries({
    setup,
    publish,
    bindings,
    validation,
    scanner,
    rejection,
    authorization,
    recovery,
    "deployment-recovery": deploymentRecovery,
    ...(gate ? {
      qualification: () => qualification.extend({state,owner,approver,api,group,versions,matrix,rollout,approve,terminal,job,customer,wait,converge,check,save,root}),
      security: () => require("./adversarial.cjs").security(module.exports.context),
      "runtime-controls": () => require("./adversarial.cjs").runtimeControls(module.exports.context),
      browser: async () => {
        await require("./browser.cjs").inspect({state,owner,base,matrix,root});
        gate.report.onboardingRedoEvidence = await require("./onboarding-redo.cjs").inspect({ ...module.exports.context, base });
      },
      privacy: async () => { require("../../../scripts/certops-distribution-privacy").audit(process.env.TT_UX_PROJECT, path.join(root,"privacy.json"), (await versions()).filter(v=>v.state==="published").map(v=>v.id)); if(gate)gate.report.privacyEvidence={file:"privacy.json",sha256:crypto.createHash("sha256").update(fs.readFileSync(path.join(root,"privacy.json"))).digest("hex")}; },
    } : {}),
    transfer,
  }))
    if (phase === "all" || phase === "functional" && name !== "transfer" || phase === name) {
      if (name === "transfer" && nativeOpenBao) nativeService = await observeNativeOpenBaoConsumer(nativeOpenBao);
      await step(name, fn);
    }
  if (phase === "all" || phase === "functional") {
    const facts = await customer("facts", "issuer", {
      certificateId: state.certificateId,
    });
    assert.equal(facts.orders.length, 3);
    state.passed = true;
    state.finishedAt = new Date().toISOString();
    state.databaseInjection = false;
    state.experimentalAgentBuild = true;
    state.workspaceTransferSkipped = phase === "functional";
    state.limits = [
      "Core lab only; Cloud/Enterprise billing/license flows are not exercised here.",
      "Lab-only experimental build, Pebble CA and development Vault token; no customer/release qualification.",
      "Never-claimed cancellation is not exercised: no standalone public job-cancel API exists, and agent retirement fences claimed/running work only.",
      "Historical backfill cannot be manufactured through public APIs; previous migration regression remains separate evidence.",
    ];
    save();
    fs.writeFileSync(
      root + "/report.json",
      JSON.stringify(
        {
          passed: true,
          coreCommit: state.coreCommit,
          materialProvider: state.materialProvider,
          certificateMode: state.certificateMode,
          runId: state.runId,
          workspaceId: state.workspaceId,
          checks: state.checks,
          acmeOrders: 3,
          databaseInjection: false,
          limits: state.limits,
        },
        null,
        2,
      ) + "\n",
    );
    console.log(
      "Lab journey passed. Dashboard " +
        base +
        "; workspace " +
        state.workspaceId,
    );
    if (gate && process.env.TT_UX_PACKAGE_ACCEPTANCE === "1") {
      gate.report.packageAcceptance = await customer("package-proof", "issuer");
      assert.equal(gate.report.packageAcceptance.candidateSha, process.env.TT_UX_CORE_COMMIT);
    }
    if (gate) await gate.finish({requiredScenarios:qualification.PHASES.map(p=>"distribution-"+p)});
  }
  return { nativeService: nativeService?.nativeService ?? null, nativeOpenBaoFacts: nativeService ?? null };
}
module.exports = { main, context: {
  state, owner, approver, api, group, versions, matrix, rollout, approve, terminal, job, customer, wait, converge,
  check, save, root, base, controlBase, mailBase, certificateSans, openSession, setup, preparePublication, bindings,
  observeNativeOpenBaoConsumer,
} };
if (require.main === module) main().catch(async (e) => {
  if (gate) { gate.report.status="failed"; try {await gate.finish({requiredScenarios:qualification.PHASES.map(p=>"distribution-"+p)});} catch {} }
  state.passed = false;
  state.finishedAt = new Date().toISOString();
  save();
  fs.writeFileSync(
    root + "/report.json",
    JSON.stringify(
      {
        passed: false,
        coreCommit: state.coreCommit,
        certificateMode: state.certificateMode,
        runId: state.runId,
        workspaceId: state.workspaceId,
        completed: state.completed,
        checks: state.checks,
        databaseInjection: false,
        experimentalAgentBuild: true,
        failure: e.message,
        failedPhase: process.argv[2] || "all",
      },
      null,
      2,
    ) + "\n",
  );
  console.error(e);
  process.exitCode = 1;
});
