import { describe, it } from "node:test";
import assert from "node:assert";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");
const openApiPath = path.join(
  repoRoot,
  "packages/contracts/openapi/openapi.yaml",
);
const authCompatPath = path.join(
  repoRoot,
  "packages/contracts/api/auth-route-compat.contract.json",
);

describe("API OpenAPI conformance contract", () => {
  it("documents authentication and membership errors for the notification list", () => {
    const yaml = fs.readFileSync(openApiPath, "utf8");
    const start = yaml.indexOf("  /api/v1/workspaces/{id}/notifications:");
    const end = yaml.indexOf(
      "  /api/v1/workspaces/{id}/notifications/{notificationId}/read:",
      start,
    );
    assert.ok(start >= 0 && end > start);
    const endpoint = yaml.slice(start, end);
    assert.match(endpoint, /"401":\s+\$ref: "#\/components\/responses\/Unauthorized"/);
    assert.match(endpoint, /"403":\s+\$ref: "#\/components\/responses\/Forbidden"/);
  });

  it("declares a UUID notification ID and a validation response for mark-read", () => {
    const yaml = fs.readFileSync(openApiPath, "utf8");
    const start = yaml.indexOf(
      "  /api/v1/workspaces/{id}/notifications/{notificationId}/read:",
    );
    const end = yaml.indexOf(
      "  /api/v1/workspaces/{id}/notifications/read-all:",
      start,
    );
    assert.ok(start >= 0 && end > start);
    const endpoint = yaml.slice(start, end);
    assert.match(
      endpoint,
      /name: notificationId\s+in: path\s+required: true\s+schema:\s+type: string\s+format: uuid/,
    );
    assert.match(endpoint, /"400":\s+description: Invalid notification ID/);
  });

  it("allows an audit event without an actor or target ID", () => {
    const yaml = fs.readFileSync(openApiPath, "utf8");
    const event = yaml.match(/\n    AuditEvent:\n([\s\S]*?)(?=\n    \w+:|$)/);
    assert.ok(event);
    assert.match(event[1], /actor_user_id:\s+type: integer\s+nullable: true/);
    assert.match(event[1], /actor_display_name:\s+type: string\s+nullable: true/);
    // Only one branch can accept null, otherwise oneOf rejects it.
    assert.match(
      event[1],
      /target_id:\s+oneOf:\s+- type: integer\s+nullable: true\s+- type: string/,
    );
  });

  it("allows nullable persisted notification messages", () => {
    const yaml = fs.readFileSync(openApiPath, "utf8");
    const start = yaml.indexOf("  /api/v1/workspaces/{id}/notifications:");
    const end = yaml.indexOf(
      "  /api/v1/workspaces/{id}/notifications/{notificationId}/read:",
      start,
    );
    assert.ok(start >= 0 && end > start);
    assert.match(
      yaml.slice(start, end),
      /\n\s+message:\s*\n\s+type: string\s*\n\s+nullable: true/,
    );
  });

  it("documents the nullable expiry of an onboarding AD CS issuer check", () => {
    const yaml = fs.readFileSync(openApiPath, "utf8");
    const start = yaml.indexOf("  /api/v1/workspaces/{id}/onboarding/{flow}/summary:");
    const end = yaml.indexOf("  /api/v1/workspaces/{id}/onboarding/{flow}/reset:", start);
    assert.ok(start >= 0 && end > start);
    assert.match(yaml.slice(start, end), /preflightExpiresAt:\s+type: string\s+format: date-time\s+nullable: true/);
  });

  it("matches token management path parameters and import requirements", () => {
    const yaml = fs.readFileSync(openApiPath, "utf8");
    for (const suffix of ["", "/{tokenId}"]) {
      const route = `  /api/v1/workspaces/{workspaceId}/automation-tokens${suffix}:`;
      const start = yaml.indexOf(route);
      assert.ok(start >= 0, route);
      const params = yaml.slice(start, yaml.indexOf("\n  /", start + route.length));
      assert.match(params, /name: workspaceId, in: path, required: true, schema: \{ type: string, format: uuid \}/);
    }
    const request = yaml.slice(yaml.indexOf("    IntegrationImportRequest:"), yaml.indexOf("    IntegrationImportResponse:"));
    assert.match(request, /Automation tokens require the top-level scan_id/);
    assert.match(request, /\n        scan_id:\s+type: string\s+format: uuid/);
    assert.doesNotMatch(request.slice(0, request.indexOf("        workspace_id:")), /minItems:/);
    for (const route of ["vault/import", "import"]) {
      const start = yaml.indexOf("  /api/v1/integrations/" + route + ":");
      assert.ok(start >= 0, route);
      assert.match(yaml.slice(start, yaml.indexOf("\n  /", start + 3)), /\n        "409":/);
    }
    assert.match(request, /enabled:\s+type: boolean\s+default: false/);
    assert.match(request, /provider:\s+type: string\s+enum: \[github, gitlab, vault, aws, azure, azure-ad, gcp\]/);
    for (const schema of ["CertOpsJob", "CertOpsJobDetail"]) {
      const start = yaml.indexOf(`    ${schema}:\n`);
      assert.ok(start >= 0, schema);
      const job = yaml.slice(start).split(/\n    \w/)[0];
      assert.match(job, /requestedViaAutomationToken:\s+type: boolean/);
      assert.match(job, /isAutomationTokenCreator:\s+type: boolean/);
    }
  });

  it("documents the linked automation expiry and the conflicts for each inventory write", () => {
    const yaml = fs.readFileSync(openApiPath, "utf8");
    const token = yaml.split("\n    Token:\n")[1]?.split(/\n    \w/)[0];
    assert.ok(token, "Token schema");
    assert.match(
      token,
      /automation_token_expires_on:\s+type: string\s+format: date\s+readOnly: true/,
    );
    for (const operation of ["createToken", "updateTokenById"]) {
      const block = yaml.split(`operationId: ${operation}\n`)[1]?.split(/\n    \w/)[0];
      assert.ok(block, operation);
      const conflict = block.split('        "409":')[1]?.split(/\n        "/)[0];
      assert.ok(conflict, `${operation} conflict`);
      assert.match(conflict, /AUTOMATION_TOKEN_EXPIRY_MANAGED/);
      assert.match(conflict, /VERIFIED_CERTIFICATE_EXPIRY_REQUIRED/);
      assert.match(
        conflict,
        /example:\s+error: This reminder follows the automation token's expiration\. Create a replacement token in Workspaces to change it\.\s+code: AUTOMATION_TOKEN_EXPIRY_MANAGED/,
      );
      if (operation === "createToken") {
        assert.match(conflict, /DUPLICATE_TOKEN/);
        assert.doesNotMatch(conflict, /CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED/);
      } else {
        assert.match(conflict, /CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED/);
        assert.doesNotMatch(conflict, /DUPLICATE_TOKEN/);
      }
    }
  });

  it("defines required core and integration paths in static OpenAPI", () => {
    const yaml = fs.readFileSync(openApiPath, "utf8");
    const requiredPaths = [
      "/health:",
      "/api/auth/features:",
      "/api/session:",
      "/api/csrf-token:",
      "/auth/login:",
      "/auth/verify-2fa:",
      "/api/v1/integrations/vault/scan:",
      "/api/v1/integrations/vault/import:",
      "/api/v1/integrations/github/scan:",
      "/api/v1/integrations/gitlab/scan:",
      "/api/v1/integrations/aws/scan:",
      "/api/v1/integrations/azure/scan:",
      "/api/v1/integrations/azure-ad/scan:",
      "/api/v1/integrations/gcp/scan:",
    ];

    for (const marker of requiredPaths) {
      assert.ok(
        yaml.includes(marker),
        `OpenAPI is missing required path marker: ${marker}`,
      );
    }
  });

  it("keeps auth-route-compat contract aligned with static OpenAPI", () => {
    const yaml = fs.readFileSync(openApiPath, "utf8");
    const authCompat = JSON.parse(fs.readFileSync(authCompatPath, "utf8"));
    const stableRoutes = authCompat?.guarantees?.stableRoutes || [];
    assert.ok(stableRoutes.length > 0, "stableRoutes must be non-empty");

    for (const route of stableRoutes) {
      assert.ok(route.path, "each stable route requires path");
      const marker = `${route.path}:`;
      assert.ok(
        yaml.includes(marker),
        `auth-route-compat contains path missing in OpenAPI: ${route.path}`,
      );
    }
  });

  it("VaultScanRequest oneOf forbids mixed token and AppRole fields", () => {
    const yaml = fs.readFileSync(openApiPath, "utf8");
    const start = yaml.indexOf("    VaultScanRequest:");
    assert.ok(start >= 0, "VaultScanRequest schema is missing");
    const next = yaml.indexOf("\n    VaultMountsRequest:", start);
    const block = yaml.slice(start, next > start ? next : start + 4000);
    assert.match(block, /oneOf:/);
    assert.match(block, /required: \[token\]/);
    assert.match(block, /required: \[roleId, secretId\]/);
    assert.match(block, /required: \[roleId\]/);
    assert.match(block, /required: \[secretId\]/);
    assert.match(block, /required: \[authMount\]/);
    assert.match(block, /minLength: 1/);
    assert.match(block, /not:\s*\n\s+required: \[token\]/);
  });
});
