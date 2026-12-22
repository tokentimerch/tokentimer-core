"use strict";
/** Paid qualification infrastructure is an explicit repository opt-in. Scheduled jobs
 * may only finish/clean an already owned manual campaign, never create a lab. */
const { createHash } = require("node:crypto");
const { isDeepStrictEqual: same } = require("node:util");
const KV = "certops-azure-keyvault-qualification.yml";
const KV_CLEANUP = "certops-azure-keyvault-janitor.yml";
const OPERATOR = "certops-azure-operator-qualification.yml";
const IMDS = "certops-azure-imds-qualification.yml";
const IIS_ACCESS = "certops-iis-lab-access.yml";
const IIS_RECEIVER = "certops-adcs-signed-iis-private-receiver.yml";
const IIS_RECEIVER_UPLOAD_PATH = "qualification-results/signed-iis-receiver-origin.json";
const ENTERPRISE_ADCS = "certops-enterprise-adcs-qualification.yml";
const STORE_PREPARE = "certops-adcs-store-noiis-prepare.yml";
const STORE_PREFLIGHT = "certops-adcs-store-qualification-preflight.yml";
const STORE_RECEIVER = "certops-adcs-store-private-receiver.yml";
const STORE_CALIBRATION = "certops-adcs-store-calibration.yml";
const PROVISION = Object.freeze([
  KV,
  OPERATOR,
  IMDS,
  "certops-native-issuer-reassignment.yml",
  ENTERPRISE_ADCS,
  "certops-enterprise-adcs-hierarchy-qualification.yml",
  "certops-enterprise-adcs-pending-elapsed.yml",
  "certops-enterprise-adcs-journal-phase-experiment.yml",
  "certops-enterprise-adcs-response-loss-experiment.yml",
  "certops-retention24h-prepare.yml",
  "certops-adcs-ttl24h-prepare.yml",
  "certops-retention-cadence-prepare.yml",
  STORE_PREPARE,
]);
const LIFECYCLE = Object.freeze([
  KV_CLEANUP,
  "certops-adcs-lab-janitor.yml",
  "certops-retention24h-finalize.yml",
  "certops-retention24h-janitor.yml",
  "certops-adcs-ttl24h-finalize.yml",
  "certops-adcs-ttl24h-janitor.yml",
  "certops-retention-cadence-finalize.yml",
  "certops-retention-cadence-janitor.yml",
]);
const MAIN = "github.ref == 'refs/heads/main'";
const PROVISION_IF = MAIN + " && vars.CERTOPS_ADCS_LAB_ENABLED == 'true'";
const IIS_PREPARE = "inputs.qualification_scope == 'signed-iis-prepare'";
const IIS_PREPARE_UPLOAD_IF = "success() && " + IIS_PREPARE;
const IIS_JANITOR_IF = PROVISION_IF + " && github.repository == 'tokentimerch/tokentimer-core' && " + IIS_PREPARE;
const IIS_PREPARE_LAB_IF = PROVISION_IF + " && !cancelled() && needs.plan.result == 'success' && (inputs.qualification_scope != 'signed-iis-prepare' || needs.iis-janitor.result == 'success')";
const KEYVAULT_IF =
  MAIN + " && vars.CERTOPS_AZURE_KEYVAULT_LAB_ENABLED == 'true'";
const EXPIRY_IF = KEYVAULT_IF + " && inputs.natural_expiry";
const PROVIDER_IF = KEYVAULT_IF + " && !inputs.natural_expiry";
const EXPIRY_UPLOAD_IF = "success() && steps.expiry-observation.outcome == 'success' && steps.expiry-cleanup.outcome == 'success' && (inputs.expiry_app_client_id == '' || steps.expiry-app-retirement.outcome == 'success')";
const OPERATOR_UPLOAD_IF = "success() && steps.operator-journey.outcome == 'success' && steps.operator-cleanup.outcome == 'success'";
const IMDS_IF = MAIN + " && vars.CERTOPS_AZURE_IMDS_LAB_ENABLED == 'true'";
const IMDS_UPLOAD_IF = "success() && steps.collect.outcome == 'success' && steps.scrub.outcome == 'success'";
const IIS_RECEIPT_PATH = "qualification-results/iis-arm-receipt.json";
const IIS_MAIN = MAIN + " && github.repository == 'tokentimerch/tokentimer-core'";
const IIS_READ_IF = "inputs.operation == 'read'";
const IIS_CHECK_IF = "inputs.operation == 'check-cleanup'";
const IIS_DELETE_IF = "inputs.operation == 'delete-owned-group'";
const IIS_CONDITIONS = {
  verifier: IIS_MAIN + " && " + IIS_READ_IF,
  cleanup: IIS_MAIN + " && (" + IIS_CHECK_IF + " || " + IIS_DELETE_IF + ")",
};
const STORE_MAIN = "github.repository == 'tokentimerch/tokentimer-core' && " + MAIN;
const STORE_PROVISION_IF = STORE_MAIN + " && vars.CERTOPS_ADCS_LAB_ENABLED == 'true'";
const IIS_RECEIVER_IF = STORE_MAIN + " && github.sha == inputs.reviewed_workflow_sha && github.run_attempt == 1 && vars.CERTOPS_ADCS_LAB_ENABLED == 'true'";
const STORE_CLEANUP_IF =
  "always() && needs.verify.result == 'success' && needs.prepare.result != 'success' && needs.prepare.outputs.cleanup_activation != '' && " +
  STORE_MAIN + " && needs.prepare.outputs.cleanup_activation == needs.verify.outputs.receipt_sha256";
const STORE_GROUP = "tt-certops-${{ github.run_id }}-${{ github.run_attempt }}";
const LIFECYCLE_IF = MAIN;
const SELF_APPROVAL = "TT_AZURE_LAB_SELF_APPROVAL";
const SELF_APPROVAL_REFERENCE = "${{ secrets.CERTOPS_AZURE_LAB_SELF_APPROVAL }}";
const hasScopedApproval = step => step?.env?.[SELF_APPROVAL] === SELF_APPROVAL_REFERENCE;
function allowedCondition(name, value) {
  if (name === ENTERPRISE_ADCS) return [PROVISION_IF, IIS_JANITOR_IF, IIS_PREPARE_LAB_IF].includes(value);
  if (name === KV) return [PROVIDER_IF, EXPIRY_IF, KEYVAULT_IF + " && inputs.final_package"].includes(value);
  if (name === OPERATOR) return value === KEYVAULT_IF;
  if (name === IMDS) return value === IMDS_IF;
  if (name === IIS_ACCESS) return Object.values(IIS_CONDITIONS).includes(value);
  if (name === IIS_RECEIVER) return value === IIS_RECEIVER_IF;
  if (name === STORE_PREPARE) return [STORE_PROVISION_IF, STORE_CLEANUP_IF].includes(value);
  if (name === STORE_PREFLIGHT) return value === STORE_PROVISION_IF;
  if (name === STORE_RECEIVER || name === STORE_CALIBRATION) return value === STORE_PROVISION_IF;
  return PROVISION.includes(name)
    ? value === PROVISION_IF
    : LIFECYCLE.includes(name) && value === LIFECYCLE_IF;
}

function enterpriseAdcsIisPolicy(workflow, errors) {
  const { plan, lab, "iis-janitor": janitor } = workflow.jobs || {};
  const scope = workflow.on?.workflow_dispatch?.inputs?.qualification_scope;
  const permissions = { contents: "read", "id-token": "write" };
  if (scope?.type !== "choice" || scope.default !== "comprehensive" ||
      !same(scope.options, ["comprehensive", "operator-acceptance", "signed-iis-prepare"]) ||
      Object.keys(workflow.jobs || {}).length !== 3 || plan?.if !== PROVISION_IF ||
      janitor?.if !== IIS_JANITOR_IF || janitor?.needs !== "plan" || janitor.environment !== "certops-adcs-cleanup" ||
      !same(janitor.outputs, { proof: "${{ steps.verify.outputs.proof }}", sha256: "${{ steps.verify.outputs.sha256 }}" }) ||
      !same(janitor.permissions, permissions) || lab?.if !== IIS_PREPARE_LAB_IF ||
      !same(lab.needs, ["plan", "iis-janitor"]) || lab.environment !== "certops-adcs-lab" || !same(lab.permissions, permissions) ||
      lab.env?.IIS_JANITOR_PROOF !== "${{ needs.iis-janitor.outputs.proof }}" ||
      lab.env?.IIS_JANITOR_PROOF_SHA256 !== "${{ needs.iis-janitor.outputs.sha256 }}") {
    errors.push("Signed IIS preparation requires the existing distinct protected identities and exact cleanup proof dependency");
  }
  const janitorSteps = janitor?.steps || [];
  if (janitorSteps.length !== 3 ||
      !same(janitorSteps[0], { uses: "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", with: { "persist-credentials": false } }) ||
      janitorSteps[1]?.shell !== "pwsh" || janitorSteps[1]?.run !== "./infra/certops-adcs/login-oidc.ps1" ||
      janitorSteps[2]?.id !== "verify" || janitorSteps[2]?.shell !== "pwsh" ||
      janitorSteps[2]?.run?.trim() !== ". ./infra/certops-adcs/signed-iis-preparation.ps1\nWrite-CertOpsIisJanitorProof $env:LAB_GROUP") {
    errors.push("Signed IIS janitor check must use the stock identity and read-only proof step");
  }
  const steps = lab?.steps || [];
  const provision = steps.find(step => step.id === "provision");
  const upload = steps.find(step => step.id === "iis-preparation");
  const handoff = steps.find(step => step.id === "iis-handoff");
  const teardown = steps.find(step => step.name === "Destroy owned temporary resources");
  if (!provision || upload?.if !== IIS_PREPARE_UPLOAD_IF || !same(upload.with, {
        name: "disposable-signed-iis-preparation-${{ github.run_id }}-${{ github.run_attempt }}",
        path: "qualification-results/signed-iis-preparation.json", "if-no-files-found": "error", "retention-days": 1,
      }) || handoff?.if !== IIS_PREPARE_UPLOAD_IF ||
      !same(handoff?.env, { IIS_ORIGIN_RECEIPT_SHA256: "${{ steps.provision.outputs.receipt_sha256 }}",
        IIS_ORIGIN_ARTIFACT_ID: "${{ steps.iis-preparation.outputs.artifact-id }}",
        IIS_ORIGIN_ARTIFACT_DIGEST: "${{ steps.iis-preparation.outputs.artifact-digest }}" }) ||
      handoff?.run?.trim() !== "./infra/certops-adcs/login-oidc.ps1\n. ./infra/certops-adcs/signed-iis-preparation.ps1\nWrite-CertOpsIisPreparationHandoff $env:LAB_GROUP" ||
      teardown?.if !== "always()" || teardown?.env?.IIS_HANDOFF_OK !== "${{ job.status == 'success' && steps.iis-handoff.outcome == 'success' && '1' || '0' }}" ||
      teardown?.env?.IIS_HANDOFF !== "${{ steps.iis-handoff.outputs.handoff }}" ||
      teardown?.env?.IIS_EXPECTED_HANDOFF !== "${{ format('{0}:{1}:{2}', steps.provision.outputs.receipt_sha256, steps.iis-preparation.outputs.artifact-id, steps.iis-preparation.outputs.artifact-digest) }}" ||
      !teardown?.run?.includes("$env:IIS_HANDOFF -ceq $env:IIS_EXPECTED_HANDOFF") ||
      !teardown?.run?.includes("./infra/certops-adcs/remove-owned-lab.ps1") ||
      !(steps.indexOf(provision) < steps.indexOf(upload) && steps.indexOf(upload) < steps.indexOf(handoff) && steps.indexOf(handoff) < steps.indexOf(teardown))) {
    errors.push("Signed IIS preparation may retain its lease only after the exact receipt upload and verified handoff");
  }
}

function operatorPolicy(workflow, errors) {
  const job = workflow.jobs?.["azure-operator"];
  const keys = (record, expected) =>
    record && same(Object.keys(record).sort(), [...expected].sort());
  if (!keys(workflow, ["name", "on", "permissions", "concurrency", "jobs"]) ||
      !same(workflow.permissions, { contents: "read" }) ||
      !same(workflow.concurrency, { group: "certops-azure-keyvault-provisioning", "cancel-in-progress": false }) ||
      !keys(workflow.jobs, ["azure-operator"]) ||
      !keys(job, ["if", "environment", "runs-on", "timeout-minutes", "permissions", "env", "steps"]) ||
      job.if !== KEYVAULT_IF || job.environment !== "certops-azure-keyvault-lab" ||
      job["runs-on"] !== "ubuntu-24.04" || job["timeout-minutes"] !== 90 ||
      !same(job.permissions, { contents: "read", actions: "read", "id-token": "write" })) {
    errors.push("Azure operator qualification needs one bounded, protected main job and read-only workflow permissions");
    return;
  }

  const dispatch = workflow.on?.workflow_dispatch;
  const inputs = dispatch?.inputs;
  const packageInputs = ["package_run_id", "package_artifact_id", "package_sha256"];
  const regions = ["swedencentral", "westeurope", "northeurope"];
  if (!keys(dispatch, ["inputs"]) || !keys(inputs, [...packageInputs, "location"]) ||
      packageInputs.some(key => !keys(inputs[key], ["description", "required", "type"]) ||
        inputs[key].required !== true || inputs[key].type !== "string") ||
      !keys(inputs.location, ["description", "type", "options", "default"]) ||
      inputs.location.type !== "choice" || !same(inputs.location.options, regions) ||
      inputs.location.default !== "swedencentral") {
    errors.push("Azure operator dispatch requires the immutable producer run, artifact and checksum with the reviewed regions");
  }

  const optIn = "CERTOPS_AZURE_KEYVAULT_LAB_ENABLED";
  const azureVariables = ["AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID", "AZURE_KV_ISSUER_ROLE_ID"];
  const packageVariables = packageInputs.map(name => "TT_AZURE_OPERATOR_" + name.toUpperCase());
  const roleSecrets = ["APP_ROLES", "ISSUER_CERT_PEM", "ISSUER_KEY_PEM", "CONSUMER_CERT_PEM", "CONSUMER_KEY_PEM"];
  const runBinding = [
    "GITHUB_ACTIONS", "GITHUB_REPOSITORY", "GITHUB_REPOSITORY_ID", "GITHUB_REPOSITORY_OWNER_ID",
    "GITHUB_REF", "GITHUB_WORKFLOW_REF", "GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
    "GITHUB_ACTOR_ID", "GITHUB_EVENT_NAME", "RUNNER_ENVIRONMENT", "RUNNER_TEMP", optIn, ...packageVariables, "GH_TOKEN",
  ];
  const azureBinding = ["AZURE_CONFIG_DIR", ...azureVariables, "LAB_LOCATION", "AZURE_CORE_COLLECT_TELEMETRY"];
  const approvalEnv = { [SELF_APPROVAL]: SELF_APPROVAL_REFERENCE };
  const journeyEnv = {
    ...approvalEnv,
    ...Object.fromEntries(roleSecrets.map(name =>
      ["TT_AZURE_OPERATOR_" + name, "${{ secrets.CERTOPS_AZURE_OPERATOR_" + name + " }}"])),
  };
  if (!same(job.env, {
    ...Object.fromEntries([optIn, ...azureVariables].map(name => [name, "${{ vars." + name + " }}"])),
    LAB_LOCATION: "${{ inputs.location }}",
    AZURE_CORE_COLLECT_TELEMETRY: "no",
    GH_TOKEN: "${{ github.token }}",
    ...Object.fromEntries(packageVariables.map((name, i) => [name, "${{ inputs." + packageInputs[i] + " }}"])),
    RUN_BINDING: runBinding.join(","),
    AZURE_BINDING: azureBinding.join(","),
  })) {
    errors.push("Azure operator job environment must contain only the reviewed run and ARM bindings");
  }

  if (!Array.isArray(job.steps) || job.steps.length !== 11 || job.steps.some(step => !step || typeof step !== "object")) {
    errors.push("Azure operator step inventory must be reviewed explicitly");
    return;
  }
  const [checkout, pnpm, node, approval, build, login, journey, reauth, cleanup, copy, upload] = job.steps;
  const pinned = (step, action) => new RegExp("^" + action + "@[a-f0-9]{40}$").test(step.uses || "");
  const loginCommand = "./infra/certops-azure-keyvault/login-oidc.ps1";
  if (!keys(checkout, ["uses", "with"]) || !pinned(checkout, "actions/checkout") ||
      !same(checkout.with, { "fetch-depth": 0, "persist-credentials": false }) ||
      !keys(pnpm, ["uses", "with"]) || !pinned(pnpm, "pnpm/action-setup") ||
      !same(pnpm.with, { version: require("../package.json").packageManager.split("@").at(-1) }) ||
      !keys(node, ["uses", "with"]) || !pinned(node, "actions/setup-node") ||
      !same(node.with, { "node-version": "24.22.3" }) ||
      !keys(approval, ["name", "id", "env", "run"]) ||
      approval.id !== "approval" || !same(approval.env, approvalEnv) ||
      approval.run !== "node infra/certops-azure-keyvault/lab.js github-approval" ||
      !keys(build, ["name", "run"]) || typeof build.run !== "string" ||
      // This pre-credential step sets the immutable producer image IDs on GITHUB_ENV.
      createHash("sha256").update(build.run).digest("hex") !== "8436ac28744bc5e2d6591ede1c203f6bca5dae7d375ea1359cf8fbce095c8279" ||
      !keys(login, ["name", "id", "shell", "run"]) ||
      login.id !== "azure-login" || login.shell !== "pwsh" || login.run !== loginCommand) {
    errors.push("Azure operator must verify approval and the trusted immutable producer build before ARM login");
  }

  const privileged = (action, variables) => [
    "set -euo pipefail",
    'sudo --non-interactive --preserve-env="' + variables.join(",") + '" \\',
    '  "$(command -v node)" tests/e2e/azure-keyvault-operator.cjs ' + action,
    "",
  ].join("\n");
  const bindings = ["$RUN_BINDING", "$AZURE_BINDING"];
  const producerBindings = ["CANDIDATE_DIR", "API_IMAGE", "WORKER_IMAGE", "ROLE_IMAGE"]
    .map(name => "TT_AZURE_OPERATOR_" + name);
  const journeyBindings = [...bindings, SELF_APPROVAL, ...producerBindings,
    ...roleSecrets.map(name => "TT_AZURE_OPERATOR_" + name)];
  if (!keys(journey, ["name", "id", "env", "run"]) ||
      journey.id !== "operator-journey" || !same(journey.env, journeyEnv) ||
      journey.run !== privileged("run", journeyBindings) ||
      !keys(reauth, ["name", "id", "if", "shell", "run"]) ||
      reauth.id !== "cleanup-login" || reauth.shell !== "pwsh" || reauth.run !== loginCommand ||
      reauth.if !== "always() && steps.approval.outcome == 'success' && steps.azure-login.outcome == 'success'" ||
      !keys(cleanup, ["name", "id", "if", "run"]) || cleanup.id !== "operator-cleanup" ||
      cleanup.if !== "always() && steps.cleanup-login.outcome == 'success'" ||
      cleanup.run !== privileged("cleanup", bindings)) {
    errors.push("Azure operator secrets belong to the protected journey and independent cleanup requires fresh ARM authentication");
  }

  const name = "azure-operator-final-package";
  const report = "qualification-results/" + name + ".json";
  const copyCommand = [
    "set -euo pipefail", "umask 077", "mkdir qualification-results",
    'report="$RUNNER_TEMP/tt-kvqual-$GITHUB_RUN_ID-1-operator/evidence/' + name + '.json"',
    'size="$(sudo --non-interactive stat -c %s -- "$report")"',
    "(( size > 0 && size < 131072 ))",
    'sudo --non-interactive cat -- "$report" > ' + report,
    "",
  ].join("\n");
  if (!keys(copy, ["name", "if", "run"]) || copy.if !== OPERATOR_UPLOAD_IF ||
      copy.run !== copyCommand || !keys(upload, ["uses", "if", "with"]) ||
      !pinned(upload, "actions/upload-artifact") || upload.if !== OPERATOR_UPLOAD_IF ||
      !same(upload.with, { name, path: report, "if-no-files-found": "error" })) {
    errors.push("Azure operator uploads only the bounded final report after the journey and independent cleanup pass");
  }
}

function imdsPolicy(workflow, errors) {
  const job = workflow.jobs?.lab;
  if (Object.keys(workflow.jobs || {}).join() !== "lab" ||
      workflow.concurrency?.group !== "certops-azure-imds-qualification" ||
      workflow.concurrency?.["cancel-in-progress"] !== false ||
      JSON.stringify(workflow.permissions) !== JSON.stringify({ contents: "read" }) ||
      job?.name !== "IMDS qualification" || job.if !== IMDS_IF || job["runs-on"] !== "ubuntu-latest" ||
      job.environment !== "certops-azure-imds-lab" || job["timeout-minutes"] !== 90 ||
      JSON.stringify(job.permissions) !== JSON.stringify({ contents: "read", actions: "read", "id-token": "write" }) ||
      job.services || job.strategy || job["continue-on-error"]) {
    errors.push("IMDS requires one bounded protected main job with its dedicated opt-in");
    return;
  }
  const inputs = workflow.on?.workflow_dispatch?.inputs || {};
  if (Object.keys(inputs).sort().join() !== "package_artifact_id,package_run_id,package_sha256" ||
      Object.values(inputs).some(input => input.type !== "string" || input.required !== true)) {
    errors.push("IMDS requires the immutable producer run, artifact and checksum");
  }
  const [checkout, node, verify, login, launch, reauth, collect, scrub, upload] = job.steps || [];
  const loginStep = step => step?.shell === "pwsh" && step.run === "./infra/certops-azure-keyvault/login-oidc.ps1" && !step.if;
  if (job.steps?.length !== 9 || job.steps.some(step =>
      step["continue-on-error"] || (step !== launch && step.env?.TT_IMDS_APPROVED_PLAN_B64 !== undefined) ||
      (![verify, launch, collect].includes(step) && step.env?.[SELF_APPROVAL] !== undefined)) ||
      !checkout?.uses?.startsWith("actions/checkout@") || checkout.if ||
      checkout.with?.["persist-credentials"] !== false || checkout.with.ref || checkout.with.repository ||
      !node?.uses?.startsWith("actions/setup-node@") || node.if || node.with?.["node-version"] !== "24.22.3" ||
      verify?.id !== "verify-package" || verify.if || !verify.run?.includes("scripts/certops-final-package-source.cjs") ||
      !verify.run?.trimEnd().endsWith("node infra/certops-azure-keyvault/lab.js github-imds-approval") ||
      ![verify, launch, collect].every(hasScopedApproval) ||
      JSON.stringify(workflow).split(SELF_APPROVAL_REFERENCE).length !== 4 ||
      job.env?.TT_IMDS_APPROVED_PLAN_B64 !== undefined || job.env?.[SELF_APPROVAL] !== undefined ||
      !loginStep(login) || launch?.id !== "launch" || launch.if ||
      launch.env?.TT_IMDS_APPROVED_PLAN_B64 !== "${{ secrets.TT_IMDS_APPROVED_PLAN_B64 }}" ||
      !launch.run?.includes("infra/certops-azure-keyvault/imds/launch.cjs launch") || !loginStep(reauth) ||
      collect?.id !== "collect" || collect.if || !collect.run?.includes("infra/certops-azure-keyvault/imds/launch.cjs collect") ||
      scrub?.id !== "scrub" || scrub.if !== "always()" || !scrub.run?.includes('rm -rf -- "$private" "$retained"') ||
      !upload?.uses?.startsWith("actions/upload-artifact@") || upload.if !== IMDS_UPLOAD_IF ||
      upload.with?.name !== "azure-imds-final-package" ||
      upload.with?.path !== "qualification-results/azure-imds-final-package.json" ||
      upload.with?.["if-no-files-found"] !== "error") {
    errors.push("IMDS must verify the package before login and expose only the post-teardown, scrubbed profile");
  }
}

function expiryPolicy(job, provider) {
  const steps = job.steps || [];
  const [checkout, node, approval, stage, appCheck, login, provision, observation, reauth, cleanup, retire, finalize, upload] = steps;
  const command = (step, action, condition) => step?.run === `node tests/e2e/azure-keyvault-natural-expiry.cjs ${action}` && step.if === condition;
  const loginCommand = "./infra/certops-azure-keyvault/login-oidc.ps1";
  const evidence = "azure-natural-expiration-final-package";
  return job.needs === "preflight" && job.if === EXPIRY_IF && job["runs-on"] === "ubuntu-latest" &&
    job["timeout-minutes"] === 125 && job.environment === "certops-azure-keyvault-lab" &&
    JSON.stringify(job.permissions) === JSON.stringify({ contents: "read", actions: "read", "id-token": "write" }) &&
    !job.services && !job.strategy &&
    JSON.stringify(job.env) === JSON.stringify({
      ...Object.fromEntries([
        "CERTOPS_AZURE_KEYVAULT_LAB_ENABLED", "AZURE_CLIENT_ID", "AZURE_TENANT_ID",
        "AZURE_SUBSCRIPTION_ID", "AZURE_KV_ISSUER_ROLE_ID", "AZURE_KV_ATTRIBUTES_ROLE_ID",
      ].map(name => [name, "${{ vars." + name + " }}"])),
      LAB_LOCATION: "${{ inputs.location }}",
      GH_TOKEN: "${{ github.token }}",
      AZURE_CORE_COLLECT_TELEMETRY: "no",
      TT_AZURE_EXPIRY_PACKAGE_RUN_ID: "${{ inputs.package_run_id }}",
      TT_AZURE_EXPIRY_PACKAGE_ARTIFACT_ID: "${{ inputs.package_artifact_id }}",
      TT_AZURE_EXPIRY_APP_CLIENT_ID: "${{ inputs.expiry_app_client_id }}",
      TT_AZURE_EXPIRY_APP_PRINCIPAL_ID: "${{ inputs.expiry_app_principal_id }}",
      TT_AZURE_PACKAGE_SHA256: "${{ inputs.package_sha256 }}",
    }) &&
    provider?.if === PROVIDER_IF &&
    steps.length === 13 && steps.every(step => (step === approval ? Object.keys(step.env || {}).length === 1 && hasScopedApproval(step) : !step.env) && !step["continue-on-error"]) &&
    checkout?.uses?.startsWith("actions/checkout@") && !checkout.if &&
    checkout.with?.["persist-credentials"] === false && !checkout.with.ref && !checkout.with.repository &&
    node?.uses?.startsWith("actions/setup-node@") && !node.if && node.with?.["node-version"] === "24.22.3" &&
    approval?.run === "node infra/certops-azure-keyvault/lab.js github-approval" && approval.id === "expiry-approval" && !approval.if &&
    command(stage, "stage-package") && command(appCheck, "check-application") && login?.run === loginCommand && login.shell === "pwsh" && !login.if &&
    provision?.run === "node infra/certops-azure-keyvault/lab.js provision" && !provision.if &&
    observation?.id === "expiry-observation" && command(observation, "launch") &&
    reauth?.run === loginCommand && reauth.shell === "pwsh" && reauth.id === "expiry-cleanup-auth" &&
    reauth.if === "always() && steps.expiry-approval.outcome == 'success'" &&
    cleanup?.id === "expiry-cleanup" && command(cleanup, "cleanup", "always() && steps.expiry-cleanup-auth.outcome == 'success'") &&
    retire?.id === "expiry-app-retirement" && command(retire, "confirm-application-retired", "success() && inputs.expiry_app_client_id != ''") &&
    command(finalize, "finalize", "always()") &&
    upload?.uses?.startsWith("actions/upload-artifact@") && upload.if === EXPIRY_UPLOAD_IF &&
    upload.with?.name === evidence && upload.with?.path === `qualification-results/${evidence}.json` &&
    upload.with?.["if-no-files-found"] === "error";
}

function keyvaultPolicy(name, workflow, errors) {
  const janitor = name === KV_CLEANUP;
  if (janitor) {
    if (
      JSON.stringify(Object.keys(workflow.on || {})) !==
        JSON.stringify(["schedule", "workflow_dispatch"]) ||
      JSON.stringify(workflow.on.schedule) !==
        JSON.stringify([{ cron: "43 * * * *" }]) ||
      workflow.on.workflow_dispatch != null
    )
      errors.push(
        "Key Vault cleanup requires its hourly schedule and input-free dispatch",
      );
    if (
      JSON.stringify(workflow.jobs?.cleanup?.env) !==
      JSON.stringify({
        AZURE_CLIENT_ID: "${{ vars.AZURE_CLIENT_ID }}",
        AZURE_TENANT_ID: "${{ vars.AZURE_TENANT_ID }}",
        AZURE_SUBSCRIPTION_ID: "${{ vars.AZURE_SUBSCRIPTION_ID }}",
        GH_TOKEN: "${{ github.token }}",
      })
    )
      errors.push(
        "Cleanup must use only its separate identity variables, without spending gates",
      );
  }
  const expectedJobs = janitor ? ["cleanup"] : ["preflight", "lab", "natural-expiry", "collect-final-package"];
  if (
    JSON.stringify(Object.keys(workflow.jobs || {})) !==
    JSON.stringify(expectedJobs)
  )
    errors.push("Key Vault job inventory must be reviewed explicitly");
  if (
    !workflow.permissions ||
    workflow.permissions.contents !== "read" ||
    Object.keys(workflow.permissions).length !== 1 ||
    workflow.env
  )
    errors.push(
      "OIDC and Azure variables belong only to the protected Azure job",
    );
  if (
    workflow.concurrency?.["cancel-in-progress"] !== false ||
    workflow.concurrency?.group !==
      `certops-azure-keyvault-${janitor ? "cleanup" : "provisioning"}`
  )
    errors.push(
      "Paid Key Vault campaigns require a fixed non-cancelling concurrency boundary",
    );
  const text = JSON.stringify(workflow);
  const allowedAzure = new Set([
    "AZURE_CLIENT_ID",
    "AZURE_TENANT_ID",
    "AZURE_SUBSCRIPTION_ID",
    "AZURE_KV_ISSUER_ROLE_ID",
    "AZURE_KV_ATTRIBUTES_ROLE_ID",
    "AZURE_CORE_COLLECT_TELEMETRY",
  ]);
  if (
    [...text.matchAll(/\bAZURE_[A-Z0-9_]+/g)].some(
      (match) => !allowedAzure.has(match[0]),
    ) ||
    /\$\{\{\s*secrets\./.test(janitor ? text : text.replaceAll(SELF_APPROVAL_REFERENCE, "")) ||
    (!janitor && text.split(SELF_APPROVAL_REFERENCE).length !== 3)
  )
    errors.push(
      "Only reviewed OIDC variable references are allowed, never Azure credential secrets",
    );
  for (const [id, job] of Object.entries(workflow.jobs || {})) {
    if (!janitor && id === "natural-expiry") {
      if (!expiryPolicy(job, workflow.jobs.lab))
        errors.push("Natural expiry must validate the producer before authentication and verify drainage and teardown before uploading evidence");
      continue;
    }
    if (!janitor && id === "collect-final-package") {
      const steps = job.steps || [];
      const downloads = steps.filter(step => step.uses?.startsWith("actions/download-artifact@"));
      const uploads = steps.filter(step => step.uses?.startsWith("actions/upload-artifact@"));
      if (job.if !== KEYVAULT_IF + " && inputs.final_package" || JSON.stringify(job.needs) !== JSON.stringify(["preflight", "lab"]) ||
          job.environment || job["continue-on-error"] || JSON.stringify(job.permissions) !== JSON.stringify({contents:"read",actions:"read"}) ||
          job["timeout-minutes"] !== 5 || downloads.length !== 2 ||
          JSON.stringify(job.env) !== JSON.stringify({
            CERTOPS_AZURE_KEYVAULT_LAB_ENABLED: "${{ vars.CERTOPS_AZURE_KEYVAULT_LAB_ENABLED }}",
            TT_AZURE_PACKAGE_ARTIFACT_ID: "${{ needs.preflight.outputs.artifact_id }}",
            TT_AZURE_PACKAGE_SHA256: "${{ inputs.package_sha256 }}",
          }) ||
          downloads[0].with?.["artifact-ids"] !== "${{ needs.preflight.outputs.artifact_id }}" ||
          downloads[1].with?.["artifact-ids"] !== "${{ needs.lab.outputs.evidence_id }}" ||
          downloads[0].with?.path !== "${{ runner.temp }}/azure-release-candidate/artifacts" ||
          downloads[1].with?.path !== "${{ runner.temp }}/azure-final-evidence" ||
          downloads.some(step => step.with?.["digest-mismatch"] !== "error" || step.with?.["merge-multiple"] !== true) ||
          uploads.length !== 1 || uploads[0].if !== "always()" ||
          uploads[0].with?.name !== "azure-keyvault-final-package-verdict" ||
          uploads[0].with?.path !== "qualification-results/azure-keyvault-final-package-verdict.json" ||
          uploads[0].with?.["if-no-files-found"] !== "error" ||
          !steps.some(step => step.run?.includes("certops-azure-keyvault-package.cjs collect")) ||
          steps.some(step => step["continue-on-error"] || (step.uses && !/^[^@]+@[a-f0-9]{40}$/.test(step.uses)) ||
            (step.uses?.startsWith("actions/checkout@") && (step.with?.["persist-credentials"] !== false || step.with?.ref || step.with?.repository))) ||
          /\bAZURE_(?:CLIENT|TENANT|SUBSCRIPTION|KV)_|secrets\./.test(JSON.stringify(job)) ||
          steps.some(step => /login-oidc|lab\.js|\baz\s/.test(step.run || ""))) {
        errors.push("Exact-package collector must be read-only and bind both immutable same-run artifacts");
      }
      continue;
    }
    const preflight = !janitor && id === "preflight";
    if (preflight) {
      if (
        job.environment ||
        !job.permissions ||
        Object.entries(job.permissions).some(
          ([key, value]) =>
            !["contents", "actions", "deployments"].includes(key) ||
            value !== "read",
        ) ||
        /\bAZURE_(?:CLIENT|TENANT|SUBSCRIPTION|KV)_/.test(JSON.stringify(job))
      )
        errors.push(
          "Preflight must remain unprivileged and outside Azure environments",
        );
      const first = job.steps?.[0];
      if (
        !first?.run?.includes('test "$GITHUB_REF" = refs/heads/main') ||
        !first.run.includes('test "$GITHUB_EVENT_NAME" = workflow_dispatch') ||
        !first.run.includes('test "$OPT_IN" = true') ||
        !first.run.includes('[[ "$PACKAGE_SHA256" =~ ^[a-f0-9]{64}$ ]]') ||
        first.env?.FINAL_PACKAGE !== "${{ inputs.final_package }}" || first.env?.PACKAGE_SHA256 !== "${{ inputs.package_sha256 }}" ||
        first.env?.NATURAL_EXPIRY !== "${{ inputs.natural_expiry }}" ||
        first.env?.PACKAGE_RUN_ID !== "${{ inputs.package_run_id }}" || first.env?.PACKAGE_ARTIFACT_ID !== "${{ inputs.package_artifact_id }}" ||
        first.env?.EXPIRY_APP_CLIENT_ID !== "${{ inputs.expiry_app_client_id }}" || first.env?.EXPIRY_APP_PRINCIPAL_ID !== "${{ inputs.expiry_app_principal_id }}" ||
        !first.run.includes('[[ "$EXPIRY_APP_CLIENT_ID" =~ $guid && "$EXPIRY_APP_PRINCIPAL_ID" =~ $guid ]]') ||
        !first.run.includes('test -z "$EXPIRY_APP_CLIENT_ID" && test -z "$EXPIRY_APP_PRINCIPAL_ID"') ||
        !first.run.includes('test "$FINAL_PACKAGE" = false') ||
        !first.run.includes('[[ "$PACKAGE_RUN_ID" =~ ^[1-9][0-9]{0,15}$ && "$PACKAGE_ARTIFACT_ID" =~ ^[1-9][0-9]{0,15}$ ]]')
      )
        errors.push(
          "Preflight must reject wrong refs and missing opt-in before checkout",
        );
      if (
        (job.steps || []).some((step) =>
          /login-oidc|lab\.js\s+(?:provision|cleanup|janitor)|\baz\s/.test(
            step.run || "",
          ),
        )
      )
        errors.push("Preflight cannot authenticate or mutate Azure");
      const build = job.steps?.find(step => step.name === "Build and verify the universal package before Azure authentication");
      const upload = job.steps?.find(step => step.id === "package");
      const scan = job.steps?.find(step => step.name === "Scan the retained candidate for fixed High and Critical advisories");
      if (build?.if !== "inputs.final_package" || build.env?.PACKAGE_SHA256 !== "${{ inputs.package_sha256 }}" ||
          build.env?.GOTOOLCHAIN !== "local" || build.env?.GOFLAGS !== "-buildvcs=false" ||
          !job.steps.some(step => step.uses?.startsWith("actions/setup-node@") && step.with?.["node-version"] === "24.22.3") ||
          !build.run?.includes("certops-azure-keyvault-package.cjs build") ||
          scan?.if !== "inputs.final_package" || !scan.run?.includes("acb14a030010fe9bdb9594b4ae108d9d14ef2f926d936aa0916dc62c89c058ea") ||
          !scan.run?.includes("--fail-on high --only-fixed") || job.steps.indexOf(scan) <= job.steps.indexOf(build) ||
          upload?.if !== "inputs.final_package" || upload.with?.name !== "azure-release-candidate" ||
          upload.with?.path !== "qualification-results/azure-release-candidate/" ||
          upload.with?.["if-no-files-found"] !== "error" || job.steps.indexOf(upload) <= job.steps.indexOf(scan) ||
          job.outputs?.artifact_id !== "${{ steps.package.outputs.artifact-id }}") {
        errors.push("Exact-package preflight must verify one expected digest before retaining the candidate");
      }
    } else {
      if (!allowedCondition(name, job.if))
        errors.push(
          "Exact repository opt-in and trusted-main condition required",
        );
      if (
        job.environment !==
        `certops-azure-keyvault-${janitor ? "cleanup" : "lab"}`
      )
        errors.push("Dedicated protected Key Vault environment required");
      if (
        job.permissions?.["id-token"] !== "write" ||
        job.permissions.contents !== "read" ||
        Object.entries(job.permissions).some(
          ([key, value]) =>
            !["contents", "actions", "id-token"].includes(key) ||
            (key !== "id-token" && value !== "read"),
        )
      )
        errors.push("Azure job permissions must be explicitly bounded");
      if (
        !Number.isInteger(job["timeout-minutes"]) ||
        job["timeout-minutes"] > (janitor ? 20 : 90) ||
        job["timeout-minutes"] < 1
      )
        errors.push("Azure job needs a bounded timeout");
      if (
        !janitor &&
        (job.needs !== "preflight" ||
          job.env?.TT_REAL_AZURE !== "1" ||
          job.env?.TT_AZURE_QUALIFICATION_REQUIRED !== "1")
      )
        errors.push("Real Azure campaign must be mandatory after preflight");
      const steps = job.steps || [];
      if (
        !steps.some(
          (step) =>
            step.run === "node tests/e2e/azure-keyvault-real.cjs scrub" &&
            step.if === "always()",
        )
      )
        errors.push("Always-run private staging scrub required");
      if (!janitor) {
        const approval = steps.findIndex(
          (step) => step.id === "independent-approval",
        );
        const loginSteps = steps.filter(
          (step) =>
            step.run === "./infra/certops-azure-keyvault/login-oidc.ps1",
        );
        const cleanupCondition =
          "always() && steps.independent-approval.outcome == 'success'";
        if (
          approval < 0 ||
          steps[approval].run !==
            "node infra/certops-azure-keyvault/lab.js github-approval" ||
          steps[approval].if ||
          steps[approval]["continue-on-error"] || !hasScopedApproval(steps[approval]) ||
          job.env?.[SELF_APPROVAL] !== undefined ||
          steps.some((step, index) => index !== approval && step.env?.[SELF_APPROVAL] !== undefined) ||
          steps
            .slice(0, approval)
            .some(
              (step) =>
                step.run ||
                !/^actions\/(?:checkout|setup-node)@[a-f0-9]{40}$/.test(
                  step.uses || "",
                ),
            ) ||
          steps.findIndex(
            (step) =>
              step.run === "node infra/certops-azure-keyvault/lab.js provision",
          ) <= approval ||
          loginSteps.length !== 2 ||
          steps.indexOf(loginSteps[0]) <= approval ||
          loginSteps[0].if ||
          steps.indexOf(loginSteps[1]) <= approval ||
          loginSteps[1].if !== cleanupCondition ||
          !steps.some(
            (step) =>
              step.run === "node infra/certops-azure-keyvault/lab.js cleanup" &&
              step.if === cleanupCondition,
          )
        )
          errors.push(
            "Protected run approval must precede Azure login and guard cleanup authentication",
          );
      }
      if (
        janitor &&
        !steps.some(
          (step) =>
            step.run === "node infra/certops-azure-keyvault/lab.js janitor" &&
            !step.if,
        )
      )
        errors.push(
          "Janitor must use the ownership-checked Key Vault cleanup helper",
        );
      if (
        janitor &&
        steps.some(
          (step) =>
            step.run &&
            ![
              "./infra/certops-azure-keyvault/login-oidc.ps1",
              "node infra/certops-azure-keyvault/lab.js janitor",
              "node tests/e2e/azure-keyvault-real.cjs scrub",
            ].includes(step.run),
        )
      )
        errors.push(
          "Janitor command inventory cannot provision or accept arbitrary Azure commands",
        );
      if (
        janitor &&
        (steps.length !== 5 ||
          !steps.some(
            (step) =>
              step.run === "./infra/certops-azure-keyvault/login-oidc.ps1" &&
              step.shell === "pwsh" &&
              !step.if,
          ) ||
          steps.filter((step) => step.uses).length !== 2)
      )
        errors.push(
          "Cleanup authentication, deletion and private staging scrub must remain mandatory",
        );
      if (!janitor) {
        const candidate = steps.filter(step => step.uses?.startsWith("actions/download-artifact@"));
        const login = steps.findIndex(step => step.run === "./infra/certops-azure-keyvault/login-oidc.ps1");
        if (candidate.length !== 1 || candidate[0].if !== "inputs.final_package" ||
            candidate[0].with?.["artifact-ids"] !== "${{ needs.preflight.outputs.artifact_id }}" ||
            candidate[0].with?.path !== "${{ runner.temp }}/azure-release-candidate/artifacts" ||
            candidate[0].with?.["digest-mismatch"] !== "error" || candidate[0].with?.["merge-multiple"] !== true ||
            steps.indexOf(candidate[0]) >= login || job.env?.TT_AZURE_FINAL_PACKAGE !== "${{ inputs.final_package && '1' || '0' }}" ||
            job.env?.TT_AZURE_PACKAGE_ARTIFACT_ID !== "${{ needs.preflight.outputs.artifact_id }}" ||
            job.env?.TT_AZURE_PACKAGE_SHA256 !== "${{ inputs.package_sha256 }}") {
          errors.push("Exact-package lab must consume the immutable selected artifact before authentication");
        }
        for (const command of [
          "node infra/certops-azure-keyvault/lab.js provision",
          "node tests/e2e/azure-keyvault-real.cjs prepare",
          "node tests/e2e/azure-keyvault-real.cjs run",
        ])
          if (
            !steps.some(
              (step) =>
                step.run === command && !step.if && !step["continue-on-error"],
            )
          )
            errors.push("All real Azure campaign stages are mandatory");
        const guard = steps.find((step) => step.id === "evidence-check");
        const upload = steps.find((step) =>
          step.uses?.startsWith("actions/upload-artifact@"),
        );
        if (
          guard?.run !==
            "node scripts/certops-azure-keyvault-report.js --artifact-check qualification-results" ||
          guard.if !== "always()" ||
          guard["continue-on-error"] ||
          upload?.if !==
            "always() && steps.evidence-check.outcome == 'success'" ||
          upload.with?.path?.trim() !==
            "qualification-results/azure-keyvault-evidence.json\nqualification-results/azure-keyvault-cleanup.json" ||
          upload.with?.["if-no-files-found"] !== "error" ||
          steps.filter((step) =>
            step.uses?.startsWith("actions/upload-artifact@"),
          ).length !== 1
        )
          errors.push(
            "Artifact upload must be gated by the closed sanitized evidence allowlist",
          );
      }
    }
    if (
      job["continue-on-error"] ||
      (job.steps || []).some((step) => step["continue-on-error"])
    )
      errors.push(
        "Key Vault campaign cannot hide failed prerequisites or scenarios",
      );
    if (
      (job.steps || []).some(
        (step) => step.uses && !/^[^@]+@[a-f0-9]{40}$/.test(step.uses),
      )
    )
      errors.push("Key Vault actions require immutable reviewed pins");
    for (const step of job.steps || [])
      if (
        step.uses?.startsWith("actions/checkout@") &&
        (step.with?.ref ||
          step.with?.repository ||
          step.with?.["persist-credentials"] !== false)
      )
        errors.push(
          "Checkout must use this trusted workflow SHA without persisted credentials",
        );
  }
  if (!janitor) {
    const inputs = workflow.on?.workflow_dispatch?.inputs;
    if (
      !inputs ||
      Object.keys(inputs).join() !== "location,final_package,package_sha256,natural_expiry,package_run_id,package_artifact_id,expiry_app_client_id,expiry_app_principal_id" ||
      inputs.final_package?.type !== "boolean" || inputs.final_package.default !== false ||
      inputs.package_sha256?.type !== "string" || inputs.package_sha256.default !== "" ||
      inputs.natural_expiry?.type !== "boolean" || inputs.natural_expiry.default !== false ||
      ["package_run_id", "package_artifact_id", "expiry_app_client_id", "expiry_app_principal_id"].some(key => inputs[key]?.type !== "string" || inputs[key].default !== "") ||
      inputs.location.type !== "choice" ||
      JSON.stringify(inputs.location.options) !==
        JSON.stringify(["swedencentral", "westeurope", "northeurope"])
    )
      errors.push("Only the reviewed bounded region choice is dispatchable");
  }
}
function iisAccessPolicy(workflow, errors) {
  const keys = (record, expected) => record && same(Object.keys(record).sort(), [...expected].sort());
  const dispatch = workflow.on?.workflow_dispatch;
  const inputs = dispatch?.inputs;
  if (!keys(workflow, ["name", "on", "permissions", "concurrency", "jobs"]) ||
      !keys(workflow.on, ["workflow_dispatch"]) || !keys(dispatch, ["inputs"]) ||
      !keys(inputs, ["operation", "confirmation"]) ||
      !keys(inputs.operation, ["description", "type", "options", "default"]) ||
      inputs.operation.type !== "choice" || inputs.operation.default !== "read" ||
      !same(inputs.operation.options, ["read", "check-cleanup", "delete-owned-group"]) ||
      !keys(inputs.confirmation, ["description", "type", "required"]) ||
      inputs.confirmation.type !== "string" || inputs.confirmation.required !== false ||
      !same(workflow.permissions, { contents: "read" }) ||
      !same(workflow.concurrency, { group: "certops-iis-lab-access", "cancel-in-progress": false }) ||
      !keys(workflow.jobs, ["verifier", "cleanup"])) {
    errors.push("IIS Azure access requires manual dispatch with read as the default and separate roles");
    return;
  }
  const bindings = Object.fromEntries(
    ["TENANT_ID", "SUBSCRIPTION_ID", "CLIENT_ID", "PRINCIPAL_ID", "RUN_ID"]
      .map(suffix => ["TT_IIS_" + suffix, "${{ vars.TT_IIS_" + suffix + " }}"]),
  );
  const pinned = (step, action) => typeof step?.uses === "string" && step.uses.startsWith(action + "@");
  const command = (step, mode, selectors = {}) =>
    keys(step, ["name", "run", ...Object.keys(selectors)]) &&
    Object.entries(selectors).every(([key, value]) => same(step[key], value)) &&
    step.run === "mkdir -p qualification-results && node infra/certops-iis/lab-access.cjs " + mode + " > " + IIS_RECEIPT_PATH;
  for (const [id, job] of Object.entries(workflow.jobs)) {
    const environment = "certops-iis-" + id;
    if (!keys(job, ["if", "environment", "runs-on", "timeout-minutes", "permissions", "env", "steps"]) ||
        job.if !== IIS_CONDITIONS[id] || job.environment !== environment ||
        job["runs-on"] !== "ubuntu-24.04" || job["timeout-minutes"] !== 5 ||
        !same(job.permissions, { contents: "read", "id-token": "write" }) ||
        !same(job.env, bindings) || !Array.isArray(job.steps)) {
      errors.push("IIS Azure access requires its two distinct protected main jobs with only dedicated bindings");
      continue;
    }
    const [checkout, setup, read, remove] = job.steps;
    const upload = job.steps.at(-1);
    const verifier = id === "verifier";
    const expectedOperation = verifier
      ? command(read, "read")
      : command(read, "check-cleanup", { if: IIS_CHECK_IF }) &&
        command(remove, "delete-owned-group", {
          if: IIS_DELETE_IF, env: {
            TT_IIS_CONFIRM_GROUP: "${{ inputs.confirmation }}",
            TT_IIS_EXPIRES_AT: "${{ vars.TT_IIS_EXPIRES_AT }}",
          },
        });
    if (job.steps.length !== (verifier ? 4 : 5) ||
        !keys(checkout, ["uses", "with"]) || !pinned(checkout, "actions/checkout") ||
        !same(checkout.with, { "persist-credentials": false }) ||
        !keys(setup, ["uses", "with"]) || !pinned(setup, "actions/setup-node") ||
        !same(setup.with, { "node-version": "24.22.3", "package-manager-cache": false }) ||
        !expectedOperation || !keys(upload, ["uses", "if", "with"]) ||
        !pinned(upload, "actions/upload-artifact") || upload.if !== "success()" ||
        !same(upload.with, {
          name: `iis-azure-${id}-receipt`, path: IIS_RECEIPT_PATH, "if-no-files-found": "error",
        })) {
      errors.push("IIS Azure access must run only the reviewed operation and upload its successful receipt");
    }
  }
}

function storePreparePolicy(workflow, errors) {
  const keys = (record, fields) => record && same(Object.keys(record).sort(), [...fields].sort());
  const { jobs, on, permissions, concurrency, env } = workflow;
  const inputs = on?.workflow_dispatch?.inputs;
  const inputNames = ["reviewed_workflow_sha", "media_source_sha", "media_receipt_sha256", "location"];
  const windowsVersion = inputs?.windows_version;
  const modesWithOptIn = ["prepare_recovery_infrastructure", "prepare_acme_controller_measurement"];
  if (!keys(workflow, ["name", "on", "permissions", "concurrency", "env", "jobs"]) ||
      !keys(on, ["workflow_dispatch"]) || !keys(on.workflow_dispatch, ["inputs"]) ||
      !keys(inputs, [...inputNames, "manual_janitor_run_id", "windows_version", ...modesWithOptIn]) ||
      !keys(windowsVersion, ["description", "type", "required", "default", "options"]) ||
      windowsVersion.type !== "choice" || windowsVersion.required !== true ||
      windowsVersion.default !== "2022" || !same(windowsVersion.options, ["2019", "2022", "2025"]) ||
      inputNames.some(input => !keys(inputs[input], ["description", "type", "required"]) ||
        inputs[input].type !== "string" || inputs[input].required !== true) ||
      !keys(inputs.manual_janitor_run_id, ["description", "type", "required"]) ||
      inputs.manual_janitor_run_id.type !== "string" || inputs.manual_janitor_run_id.required !== false ||
      modesWithOptIn.some(name => !keys(inputs[name], ["description", "type", "required", "default"]) ||
        inputs[name].type !== "boolean" || inputs[name].required !== false || inputs[name].default !== false) ||
      !same(permissions, { contents: "read" }) ||
      !same(concurrency, { group: "certops-adcs-store-prepare-${{ github.run_id }}-${{ github.run_attempt }}", "cancel-in-progress": false }) ||
      !same(env, { STORE_GROUP, STORE_WINDOWS_VERSION: "${{ inputs.windows_version }}" }) ||
      !keys(jobs, ["register", "verify", "prepare", "cleanup-failed"])) {
    errors.push("AD CS no-IIS lab requires its exact manual, run-owned preparation and cleanup workflow");
    return;
  }
  const azure = Object.fromEntries(["AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID"]
    .map(key => [key, "${{ vars." + key + " }}"]));
  const owner = "${{ needs.register.outputs.registration }}";
  const receipt = "${{ needs.verify.outputs.receipt_sha256 }}";
  const location = "${{ inputs.location }}";
  const activation = "${{ needs.prepare.outputs.cleanup_activation }}";
  const recovery = "${{ inputs.prepare_recovery_infrastructure && '1' || '0' }}";
  const acmeMeasurement = "${{ inputs.prepare_acme_controller_measurement && '1' || '0' }}";
  const modes = {
    register: {
      timeout: 15, actionsRead: true, output: { registration: "${{ steps.register.outputs.registration }}",
        acme_custody_sha256: "${{ steps.controller.outputs.acme_custody_sha256 }}" },
      env: { STORE_EXPECTED_SHA: "${{ inputs.reviewed_workflow_sha }}",
        STORE_MEDIA_SOURCE: "${{ inputs.media_source_sha }}", STORE_MEDIA_RECEIPT_SHA: "${{ inputs.media_receipt_sha256 }}",
        STORE_LOCATION: location },
      command: "./infra/certops-adcs/store-noiis-registration.ps1 -Mode register",
      stepId: "register",
    },
    verify: {
      timeout: 10, needs: "register", cleanupIdentity: true, actionsRead: true,
      output: { receipt: "${{ steps.verify.outputs.receipt }}", receipt_sha256: "${{ steps.verify.outputs.receipt_sha256 }}" },
      env: { GH_TOKEN: "${{ github.token }}", STORE_REGISTRATION: owner,
        STORE_MANUAL_JANITOR_RUN_ID: "${{ inputs.manual_janitor_run_id }}" },
      command: "./infra/certops-adcs/store-noiis-registration.ps1 -Mode verify",
      stepId: "verify", artifact: "disposable-store-registration-${{ github.run_id }}-${{ github.run_attempt }}",
      paths: "qualification-results/store-noiis-registration.json\nqualification-results/store-noiis-registration.sha256\n",
      missing: "error",
    },
    prepare: {
      timeout: 180, needs: ["register", "verify"],
      output: { cleanup_activation: "${{ steps.prepare.outputs.cleanup_activation }}" },
      env: { STORE_LOCATION: location, STORE_REGISTRATION_RECEIPT: "${{ needs.verify.outputs.receipt }}",
        STORE_REGISTRATION_SHA256: receipt, STORE_RECOVERY_INFRASTRUCTURE: recovery,
        STORE_ACME_CONTROLLER_MEASUREMENT: acmeMeasurement,
        STORE_ACME_VERIFIED_CUSTODY_SHA256: "${{ needs.register.outputs.acme_custody_sha256 }}" },
      command: [
        "$path = Join-Path $env:RUNNER_TEMP 'store-registration.json'",
        "try {",
        "  [IO.File]::WriteAllText($path,$env:STORE_REGISTRATION_RECEIPT,[Text.UTF8Encoding]::new($false))",
        "  ./infra/certops-adcs/provision-lab.ps1 -ResourceGroup $env:STORE_GROUP -WindowsVersion $env:STORE_WINDOWS_VERSION -Language en-US -Location $env:STORE_LOCATION -StoreNoIisPrepare 1 -StoreRegistrationReceipt $path -StoreRegistrationSha256 $env:STORE_REGISTRATION_SHA256 -StoreRecoveryInfrastructure $env:STORE_RECOVERY_INFRASTRUCTURE",
        "} finally {",
        "  Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue",
        "}",
        "",
      ].join("\n"),
      stepId: "prepare", artifact: "disposable-store-noiis-preparation-${{ github.run_attempt }}",
      paths: "qualification-results/store-noiis-infrastructure.json\nqualification-results/store-noiis-member.json\n",
    },
    "cleanup-failed": {
      timeout: 20, needs: ["register", "verify", "prepare"], cleanupIdentity: true,
      env: { STORE_REGISTRATION: owner, STORE_CLEANUP_ACTIVATION_SHA256: activation, STORE_REGISTRATION_SHA256: receipt },
      command: "./infra/certops-adcs/store-noiis-registration.ps1 -Mode remove",
      artifact: "disposable-store-noiis-cleanup-${{ github.run_attempt }}",
      paths: "qualification-results/enterprise-adcs-cleanup.json",
    },
  };
  for (const [id, mode] of Object.entries(modes)) {
    const job = jobs[id];
    const fields = ["if", "runs-on", "environment", "timeout-minutes", "permissions", "env", "steps"];
    if (mode.needs !== undefined) fields.push("needs");
    if (mode.output) fields.push("outputs");
    const access = mode.actionsRead ? { contents: "read", actions: "read", "id-token": "write" } :
      { contents: "read", "id-token": "write" };
    if (!keys(job, fields) || job.if !== (id === "cleanup-failed" ? STORE_CLEANUP_IF : STORE_PROVISION_IF) ||
        job.environment !== (mode.cleanupIdentity ? "certops-adcs-cleanup" : "certops-adcs-lab") ||
        job["runs-on"] !== "ubuntu-24.04" || job["timeout-minutes"] !== mode.timeout ||
        !same(job.needs, mode.needs) || !same(job.outputs, mode.output) ||
        !same(job.permissions, access) || !same(job.env, { ...azure, ...mode.env }) ||
        !Array.isArray(job.steps) || job.steps.length !== (id === "register" ? 4 : mode.artifact ? 4 : 3)) {
      errors.push(id + " must preserve the exact protected no-IIS lab identity, dependency and bounded run scope");
      continue;
    }
    const [checkout, admission, login, operation, upload] = id === "register"
      ? job.steps : [job.steps[0], null, ...job.steps.slice(1)];
    const commandFields = mode.stepId ? ["name", "id", "shell", "run"] : ["name", "shell", "run"];
    if (id === "register") commandFields.push("env");
    if (id === "register" && !same(admission, {
      name: "Verify the exact candidate controller source before Azure login",
      id: "controller",
      shell: "bash",
      env: { GH_TOKEN: "${{ github.token }}", STORE_RECOVERY_INFRASTRUCTURE: recovery,
        STORE_ACME_CONTROLLER_MEASUREMENT: acmeMeasurement,
        STORE_ACME_CUSTODY_BASE64: "${{ inputs.prepare_acme_controller_measurement && secrets.CERTOPS_ADCS_ACME_CONTROLLER_CUSTODY_RECEIPT_BASE64 || '' }}" },
      run: 'test "$(git rev-parse HEAD)" = "$GITHUB_SHA"\nnode infra/certops-adcs/store-noiis-controller-source.cjs\n',
    })) errors.push("register must verify the reviewed controller before Azure login");
    if (!keys(checkout, ["uses", "with"]) || !/^actions\/checkout@[a-f0-9]{40}$/.test(checkout.uses) ||
        !same(checkout.with, { "persist-credentials": false }) ||
        !same(login, { shell: "pwsh", run: "./infra/certops-adcs/login-oidc.ps1" }) ||
        !keys(operation, commandFields) || operation.shell !== "pwsh" || operation.id !== mode.stepId ||
        operation.run !== mode.command || (id === "register" && !same(operation.env, { GH_TOKEN: "${{ github.token }}" }))) {
      errors.push(id + " may run only the audited no-IIS lab operation under the exact run ownership");
    }
    if (mode.artifact && (!keys(upload, ["name", "if", "uses", "with"]) || upload.if !== "always()" ||
        !/^actions\/upload-artifact@[a-f0-9]{40}$/.test(upload.uses) ||
        !same(upload.with, { name: mode.artifact, path: mode.paths, "if-no-files-found": mode.missing || "ignore", "retention-days": 1 }))) {
      errors.push(id + " must preserve only its bounded no-IIS receipt on interruption");
    }
  }
}

function storeReceiverPolicy(workflow, errors) {
  const { receiver } = workflow.jobs || {};
  const { inputs } = workflow.on?.workflow_dispatch || {};
  const names = {
    STORE_REVIEWED_WORKFLOW_SHA: "reviewed_workflow_sha", STORE_PREPARE_WORKFLOW_SHA: "prepare_workflow_sha",
    STORE_PREPARE_RUN_ID: "prepare_run_id", STORE_PREPARE_ATTEMPT: "prepare_attempt",
    STORE_REGISTRATION_ARTIFACT_ID: "registration_artifact_id", STORE_PREPARATION_ARTIFACT_ID: "preparation_artifact_id",
    STORE_MEDIA_SOURCE: "media_source_sha", STORE_MEDIA_RECEIPT_SHA: "media_receipt_sha256",
    STORE_CALIBRATION_TRANSFER_BUNDLE: "calibration_transfer_bundle",
    STORE_CALIBRATION_MANIFEST_SHA256: "calibration_manifest_sha256",
  };
  const env = Object.fromEntries(Object.entries(names).map(([key, name]) => [key, "${{ inputs." + name + " }}"]));
  for (const key of ["AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID"])
    env[key] = "${{ vars." + key + " }}";
  for (const [key, variable] of Object.entries({
    STORE_CALIBRATION_ADMISSION_PUBLIC_KEY: "CERTOPS_ADCS_CALIBRATION_ADMISSION_PUBLIC_KEY",
    STORE_COLLECTOR_REVIEW_PUBLIC_KEY: "CERTOPS_ADCS_COLLECTOR_REVIEW_PUBLIC_KEY",
    STORE_NATIVE_REVIEW_PUBLIC_KEY: "CERTOPS_ADCS_NATIVE_REVIEW_PUBLIC_KEY",
  })) env[key] = "${{ vars." + variable + " }}";
  env.GH_TOKEN = "${{ github.token }}";
  const optionalInputs = new Set(["calibration_transfer_bundle", "calibration_manifest_sha256"]);
  const acme = "startsWith(inputs.calibration_transfer_bundle, 'acme-store:')";
  const title = "${{ " + acme + " && format('Store receiver / ACME {0}', inputs.calibration_manifest_sha256) || inputs.calibration_manifest_sha256 && format('Store receiver / calibration {0}', inputs.calibration_manifest_sha256) || 'Store private receiver' }}";
  if (!same(Object.keys(workflow.on || {}), ["workflow_dispatch"]) ||
      !same(Object.keys(workflow.jobs || {}), ["receiver"]) ||
      !same(Object.keys(inputs || {}).sort(), Object.values(names).sort()) ||
      Object.entries(inputs || {}).some(([name, input]) =>
        input.required !== !optionalInputs.has(name) || input.type !== "string" || Object.hasOwn(input, "default")) ||
      workflow["run-name"] !== title ||
      !same(workflow.permissions, { contents: "read" }) ||
      !same(workflow.concurrency, {
        group: "certops-adcs-store-receiver-${{ inputs.prepare_run_id }}-${{ inputs.prepare_attempt }}", "cancel-in-progress": false,
      }) ||
      receiver?.if !== STORE_PROVISION_IF || receiver?.["runs-on"] !== "ubuntu-24.04" ||
      receiver?.environment !== "certops-adcs-lab" || receiver?.["timeout-minutes"] !== 20 ||
      !same(receiver?.permissions, { contents: "read", actions: "read", "id-token": "write" }) ||
      !same(receiver?.env, env) || receiver?.steps?.length !== 5) {
    errors.push("Private Store receiver requires its exact protected preparation, identity and lease guard");
    return;
  }
  const [checkout, setup, deploy, acmeUpload, upload] = receiver.steps;
  const name = "disposable-store-private-receiver-${{ github.run_id }}-${{ github.run_attempt }}";
  const path = "qualification-results/store-private-media-receiver.json";
  if (!same(Object.keys(checkout).sort(), ["uses", "with"]) ||
      !/^actions\/checkout@[a-f0-9]{40}$/.test(checkout.uses || "") ||
      !same(checkout.with, { "persist-credentials": false }) ||
      !same(Object.keys(setup).sort(), ["uses", "with"]) ||
      !/^actions\/setup-node@[a-f0-9]{40}$/.test(setup.uses || "") ||
      !same(setup.with, { "node-version": "24.22.3" }) ||
      !same(Object.keys(deploy).sort(), ["name", "run", "shell"]) ||
      deploy.shell !== "pwsh" || deploy.run !== "./infra/certops-adcs/provision-store-media-receiver.ps1" ||
      !same(Object.keys(acmeUpload).sort(), ["if", "name", "uses", "with"]) ||
      !/^actions\/upload-artifact@[a-f0-9]{40}$/.test(acmeUpload.uses || "") ||
      acmeUpload.if !== "success() && " + acme || !same(acmeUpload.with, {
        name, path: path + "\nqualification-results/store-acme-member-bootstrap-public.json\n",
        "if-no-files-found": "error", "retention-days": 1,
      }) ||
      !same(Object.keys(upload).sort(), ["if", "name", "uses", "with"]) ||
      !/^actions\/upload-artifact@[a-f0-9]{40}$/.test(upload.uses || "") ||
      upload.if !== "always() && !" + acme || !same(upload.with, {
        name, path, "if-no-files-found": "ignore", "retention-days": 1,
      })) errors.push("Private Store receiver may only provision the owned receiver and publish the sanitized receipt");
}

function storeCalibrationPolicy(workflow, errors) {
  const { calibration } = workflow.jobs || {};
  const { inputs } = workflow.on?.workflow_dispatch || {};
  const names = {
    STORE_REVIEWED_WORKFLOW_SHA: "reviewed_workflow_sha", STORE_PREPARE_WORKFLOW_SHA: "prepare_workflow_sha",
    STORE_REGISTRATION_ARTIFACT_ID: "registration_artifact_id", STORE_PREPARATION_ARTIFACT_ID: "preparation_artifact_id",
    STORE_RECEIVER_RUN_ID: "receiver_run_id", STORE_RECEIVER_ARTIFACT_ID: "receiver_artifact_id",
    STORE_RECEIVER_RECEIPT_SHA256: "receiver_receipt_sha256", STORE_CALIBRATION_TRANSFER_BUNDLE: "calibration_transfer_bundle",
    STORE_CALIBRATION_MANIFEST_SHA256: "calibration_manifest_sha256", STORE_HANDOFF_CIPHERTEXT_SHA256: "handoff_ciphertext_sha256",
  };
  const env = Object.fromEntries(Object.entries(names).map(([key, name]) => [key, "${{ inputs." + name + " }}"]));
  for (const key of ["AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID"]) env[key] = "${{ vars." + key + " }}";
  env.GH_TOKEN = "${{ github.token }}";
  env.STORE_COLLECTOR_REVIEW_PUBLIC_KEY = "${{ vars.CERTOPS_ADCS_COLLECTOR_REVIEW_PUBLIC_KEY }}";
  env.STORE_NATIVE_REVIEW_PUBLIC_KEY = "${{ vars.CERTOPS_ADCS_NATIVE_REVIEW_PUBLIC_KEY }}";
  if (!same(Object.keys(workflow.on || {}), ["workflow_dispatch"]) ||
      !same(Object.keys(workflow.jobs || {}), ["calibration"]) ||
      !same(Object.keys(inputs || {}).sort(), Object.values(names).sort()) ||
      Object.values(inputs || {}).some(input => input.type !== "string" || input.required !== true || Object.hasOwn(input, "default")) ||
      workflow["run-name"] !== "Store calibration / receiver ${{ inputs.receiver_run_id }} / ${{ inputs.calibration_manifest_sha256 }}" ||
      !same(workflow.permissions, { contents: "read" }) ||
      !same(workflow.concurrency, { group: "certops-adcs-store-calibration-${{ inputs.receiver_run_id }}", "cancel-in-progress": false }) ||
      calibration?.if !== STORE_PROVISION_IF || calibration?.environment !== "certops-adcs-lab" ||
      calibration?.["runs-on"] !== "ubuntu-24.04" || calibration?.["timeout-minutes"] !== 30 ||
      !same(calibration?.permissions, { contents: "read", actions: "read", "id-token": "write" }) ||
      !same(calibration?.env, env) || calibration?.steps?.length !== 4) {
    errors.push("Store calibration requires a fresh protected dispatch with an exact completed receiver");
    return;
  }
  const [checkout, setup, run, upload] = calibration.steps;
  if (!same(checkout, { uses: "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", with: { "persist-credentials": false } }) ||
      !same(setup, { uses: "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce", with: { "node-version": "24.22.3" } }) ||
      !same(run, { name: "Run calibration on the original Windows member", shell: "pwsh",
        run: "./infra/certops-adcs/run-store-calibration-continuation.ps1" }) ||
      !same(upload, { name: "Preserve the sanitized calibration result", if: "always()",
        uses: "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9", with: {
          name: "disposable-store-calibration-${{ github.run_id }}-${{ github.run_attempt }}",
          path: "qualification-results/store-calibration-continuation.json", "if-no-files-found": "ignore", "retention-days": 1,
        } })) errors.push("Store calibration may only run the reviewed continuation and retain its sanitized result");
}

function iisReceiverPolicy(workflow, errors) {
  const hasKeys = (value, fields) => Boolean(value) && same(Object.keys(value).sort(), [...fields].sort());
  const receiver = workflow.jobs?.receiver;
  const dispatch = workflow.on?.workflow_dispatch;
  if (!hasKeys(workflow, ["name", "run-name", "on", "permissions", "concurrency", "jobs"]) ||
      workflow.name !== "CertOps / Verify the private signed IIS receiver" ||
      workflow["run-name"] !== "${{ format('Signed IIS receiver / {0}', inputs.manifest_sha256) }}" ||
      !hasKeys(workflow.on, ["workflow_dispatch"]) || !hasKeys(dispatch, ["inputs"]) ||
      !hasKeys(dispatch.inputs, ["reviewed_workflow_sha", "manifest_sha256", "request_base64"]) ||
      !Object.values(dispatch.inputs).every(value => hasKeys(value, ["type", "description", "required"]) &&
        value.type === "string" && typeof value.description === "string" && value.required === true) ||
      !same(workflow.permissions, { contents: "read" }) ||
      !same(workflow.concurrency, { group: "certops-adcs-signed-iis-receiver-${{ inputs.manifest_sha256 }}", "cancel-in-progress": false }) ||
      !hasKeys(workflow.jobs, ["receiver"]) ||
      !hasKeys(receiver, ["if", "runs-on", "environment", "timeout-minutes", "permissions", "env", "steps"]) ||
      !allowedCondition(IIS_RECEIVER, receiver.if) || receiver.environment !== "certops-adcs-lab" ||
      receiver["runs-on"] !== "ubuntu-24.04" || receiver["timeout-minutes"] !== 12 ||
      !same(receiver.permissions, { actions: "read", contents: "read", "id-token": "write" })) {
    errors.push("Signed IIS origin readback requires the exact first protected main attempt and manifest title");
    return;
  }
  const [checkout, node, readback, upload] = receiver.steps || [];
  if (!same(receiver.env, {
      GH_TOKEN: "${{ github.token }}", IIS_REVIEWED_WORKFLOW_SHA: "${{ inputs.reviewed_workflow_sha }}",
      IIS_MANIFEST_SHA256: "${{ inputs.manifest_sha256 }}", IIS_REQUEST_BASE64: "${{ inputs.request_base64 }}",
      AZURE_CLIENT_ID: "${{ vars.AZURE_CLIENT_ID }}", AZURE_TENANT_ID: "${{ vars.AZURE_TENANT_ID }}",
      AZURE_SUBSCRIPTION_ID: "${{ vars.AZURE_SUBSCRIPTION_ID }}",
    }) || receiver.steps?.length !== 4 ||
    !same(checkout, { uses: "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
      with: { ref: "${{ github.sha }}", "persist-credentials": false } }) ||
    !same(node, { uses: "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce", with: { "node-version": "24.22.3" } }) ||
    !same(readback, { name: "Verify the original IIS member and issue its bootstrap readback",
      run: "node infra/certops-adcs/signed-iis/open-signed-iis-receiver.cjs" }) ||
    !same(upload, { uses: "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9", if: "success()", with: {
      name: "disposable-signed-iis-receiver-origin-${{ github.run_id }}-${{ github.run_attempt }}",
      path: IIS_RECEIVER_UPLOAD_PATH, "if-no-files-found": "error", "retention-days": 1,
    } })) {
    errors.push("Signed IIS receiver may only run the original origin readback and retain its bounded success result");
  }
}

function validate(name, workflow) {
  const errors = [];
  if (name === IIS_RECEIVER) {
    iisReceiverPolicy(workflow, errors);
    return errors;
  }
  if (name === IIS_ACCESS) {
    iisAccessPolicy(workflow, errors);
    return errors;
  }
  if (name === STORE_PREPARE) {
    storePreparePolicy(workflow, errors);
    return errors;
  }
  if (name === STORE_RECEIVER) {
    storeReceiverPolicy(workflow, errors);
    return errors;
  }
  if (name === STORE_CALIBRATION) {
    storeCalibrationPolicy(workflow, errors);
    return errors;
  }
  if (name === STORE_PREFLIGHT) {
    const verify = workflow.jobs?.verify;
    const keys = (record, expected) => record && same(Object.keys(record).sort(), [...expected].sort());
    if (!keys(workflow, ["name", "on", "permissions", "concurrency", "jobs"]) ||
        !same(Object.keys(workflow.on || {}), ["workflow_dispatch"]) ||
        !same(Object.keys(workflow.jobs || {}), ["verify"]) ||
        !same(workflow.permissions, { contents: "read" }) ||
        !same(verify?.permissions, { contents: "read", actions: "read" }) ||
        verify?.environment !== "certops-adcs-lab" || verify?.if !== STORE_PROVISION_IF ||
        !keys(verify, ["if", "runs-on", "environment", "timeout-minutes", "permissions", "env", "steps"]) ||
        verify?.["runs-on"] !== "ubuntu-24.04" || verify?.["timeout-minutes"] !== 8 ||
        !same(verify?.env, {
          GH_TOKEN: "${{ github.token }}",
          STORE_REVIEWED_WORKFLOW_SHA: "${{ inputs.reviewed_workflow_sha }}",
          STORE_PREPARE_WORKFLOW_SHA: "${{ inputs.prepare_workflow_sha }}",
          STORE_PREPARE_RUN_ID: "${{ inputs.prepare_run_id }}",
          STORE_PREPARE_ATTEMPT: "${{ inputs.prepare_attempt }}",
          STORE_REGISTRATION_ARTIFACT_ID: "${{ inputs.registration_artifact_id }}",
          STORE_PREPARATION_ARTIFACT_ID: "${{ inputs.preparation_artifact_id }}",
          STORE_MEDIA_SOURCE: "${{ inputs.media_source_sha }}",
          STORE_MEDIA_RECEIPT_SHA: "${{ inputs.media_receipt_sha256 }}",
        }))
      errors.push("Store preparation preflight must be read-only and require its protected main dispatch");
    const steps = Array.isArray(verify?.steps) ? verify.steps : [];
    const [checkout, setup, review] = steps;
    if (steps.length !== 3 ||
        !keys(checkout, ["uses", "with"]) || !/^actions\/checkout@[a-f0-9]{40}$/.test(checkout.uses) ||
        !same(checkout.with, { "persist-credentials": false }) ||
        !keys(setup, ["uses", "with"]) || !/^actions\/setup-node@[a-f0-9]{40}$/.test(setup.uses) ||
        !same(setup.with, { "node-version": "24.22.3" }) ||
        !same(review, {
          name: "Verify preparation and any signed Store review",
          run: "node infra/certops-adcs/store-noiis-qualification-inputs.cjs",
          env: {
            STORE_NATIVE_REVIEW_RECEIPT: "${{ inputs.native_review_receipt }}",
            STORE_NATIVE_REVIEW_SIGNATURE: "${{ inputs.native_review_signature }}",
            STORE_NATIVE_REVIEW_PUBLIC_KEY: "${{ vars.CERTOPS_ADCS_NATIVE_REVIEW_PUBLIC_KEY }}",
            STORE_COLLECTOR_REVIEW: "${{ inputs.collector_review }}",
            STORE_COLLECTOR_REVIEW_PUBLIC_KEY: "${{ vars.CERTOPS_ADCS_COLLECTOR_REVIEW_PUBLIC_KEY }}",
          },
        })) errors.push("Store review must use the trusted checkout and protected custodian keys");
  }
  const known = PROVISION.includes(name) || LIFECYCLE.includes(name);
  const runs = Object.values(workflow.jobs || {}).flatMap((job) =>
    (job.steps || []).map((step) => step.run || ""),
  );
  const azure =
    JSON.stringify(workflow).includes("AZURE_") ||
    Object.values(workflow.jobs || {}).some((job) =>
      (job.steps || []).some(
        (step) =>
          typeof step.uses === "string" && step.uses.startsWith("azure/login@"),
      ),
    ) ||
    runs.some((run) =>
      /\baz\s+(?:login|rest|keyvault|identity|role|group\s+create|vm\s+create|deployment\s+(?:(?:group|sub)\s+)?create)\b/.test(
        run,
      ),
    ) ||
    runs.some((run) =>
      /infra\/certops-(?:adcs\/(?:login-oidc|provision-lab)|azure-keyvault\/|iis\/lab-access\.cjs)|azure-keyvault-(?:real|operator)\.cjs|certops-(?:retention24h|retention-cadence|adcs-ttl24h)-azure\.js/.test(
        run,
      ),
    );
  if (azure && !known)
    errors.push(
      "Azure workflow is outside the reviewed qualification lifecycle inventory",
    );
  if (!known) return errors;
  const events = Object.keys(workflow.on || {});
  if (PROVISION.includes(name) && events.join(",") !== "workflow_dispatch")
    errors.push("Azure provisioning must be explicit manual dispatch only");
  if (
    LIFECYCLE.includes(name) &&
    events.some((event) => !["workflow_dispatch", "schedule"].includes(event))
  )
    errors.push(
      "Azure lifecycle may only finalize or clean an existing manual campaign",
    );
  if (
    LIFECYCLE.includes(name) &&
    runs.some((run) =>
      /provision-lab|lab\.js\s+provision|azure-keyvault-operator\.cjs\s+run|\baz\s+(?:keyvault\s+create|identity\s+create|role\s+assignment\s+create|group\s+create|vm\s+create|deployment\s+(?:(?:group|sub)\s+)?create)\b/.test(
        run,
      ),
    )
  )
    errors.push("Scheduled Azure lifecycle cannot provision resources");
  if ([KV, KV_CLEANUP].includes(name)) {
    keyvaultPolicy(name, workflow, errors);
    return errors;
  }
  if (name === OPERATOR) {
    operatorPolicy(workflow, errors);
    return errors;
  }
  if (name === IMDS) {
    imdsPolicy(workflow, errors);
    return errors;
  }
  if (name === ENTERPRISE_ADCS) enterpriseAdcsIisPolicy(workflow, errors);
  for (const job of Object.values(workflow.jobs || {})) {
    if (!allowedCondition(name, job.if))
      errors.push(
        "Exact repository opt-in and trusted-main condition required",
      );
    if (LIFECYCLE.includes(name) && job.environment !== "certops-adcs-cleanup")
      errors.push(
        "Scheduled cleanup/finalization requires the independent unattended cleanup environment",
      );
  }
  return errors;
}
module.exports = {
  PROVISION,
  LIFECYCLE,
  PROVISION_IF,
  KEYVAULT_IF,
  OPERATOR,
  OPERATOR_UPLOAD_IF,
  EXPIRY_UPLOAD_IF,
  IMDS_UPLOAD_IF,
  IIS_ACCESS,
  IIS_RECEIVER,
  IIS_RECEIVER_UPLOAD_PATH,
  ENTERPRISE_ADCS,
  IIS_PREPARE_UPLOAD_IF,
  IIS_RECEIPT_PATH,
  STORE_PREPARE,
  LIFECYCLE_IF,
  allowedCondition,
  validate,
};
