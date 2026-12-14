# Core API versioning policy

**Status** — Proposed

Core uses `/api/v1` for versioned routes. In the OpenAPI document, `openapi` identifies the specification format and `info.version` identifies the contract revision. Read those values from the contract shipped with the Core release you target. A change to either field can ship without changing the route version when the public contract remains compatible. Core's contract is the shared compatibility baseline for Core, Cloud, and Enterprise. Documented variant differences in availability, entitlements, and limits remain part of the contract for the affected variant. [Core OpenAPI contract](../packages/contracts/openapi/openapi.yaml)

## Compatibility within a version

An existing client should continue to work against a newer server release that serves the same API version. Preserve documented requests, responses, and observable behavior for each operation. This covers consumers that use the API directly and consumers that generate clients from the OpenAPI contract.

- **Requests.** Continue accepting previously valid inputs with the same meaning. New operations and optional inputs can ship in the existing version when callers that omit them get the existing behavior.
- **Responses.** Preserve documented fields, types, nullability, status codes, error codes, headers, and media types for existing requests. A new response field is compatible where the contract permits unknown properties and supported clients can ignore them. A new value in a closed response enum is breaking because clients may reject it or handle existing values exhaustively.
- **Behavior.** Preserve documented authentication requirements, scopes, defaults, pagination, ordering guarantees, idempotency, and side effects. Keep documented variant-specific behavior in view when assessing a shared operation.
- **Generated clients.** Keep published `operationId` values and schema names stable where generators expose them as public identifiers. A contract edit can break client source compatibility even when HTTP traffic is unchanged.
- **Discovery.** Preserve well-known OAuth discovery URLs and their documented behavior, including the metadata that points clients to versioned resources. Review discovery alongside route changes because clients can depend on both surfaces.

## Breaking changes

A change is breaking if a client using the documented contract must change its code or configuration to keep working. Examples include removing or renaming an operation or field, making an optional input required, tightening validation for previously valid input, changing a field's type or nullability, dropping a supported credential or media type, and changing a documented default or error outcome for existing requests.

Review changes against the last stable contract for each affected API version. Use an OpenAPI diff to identify structural changes and inspect client-visible behavior that the diff cannot capture. For changes to shared operations, account for the variants that serve them and check representative existing requests and generated client interfaces where affected.

## Deprecation and retirement

1. Mark deprecated operations or fields with `deprecated: true` in the OpenAPI contract. Publish a release note and migration guidance that identify the affected API version and variants, the replacement or migration path, and the earliest retirement date or release.
2. Keep the deprecated surface working during the notice period. The proposed minimum is six months from the later of public notice and stable availability of the replacement, if one is offered. For self-hosted Core, identify the first release that may remove the surface. For hosted variants, publish the planned retirement date.
3. Remove a deprecated surface only when retiring its API version or in a new version while the old version continues to serve it. Deprecation alone does not permit removal from a supported version.

An urgent security fix may require a shorter notice period or a compatibility exception. Keep the change as narrow as practicable and communicate the client impact and available migration steps as soon as disclosure permits.

## When to introduce a new API version

Introduce a new route version, such as `/api/v2`, when a needed breaking change cannot be delivered through an additive operation or opt-in behavior within the current version. A change to the OpenAPI specification format or the contract revision alone does not warrant a new route version.

Before releasing a new version, document the client impact, the operations and variants in scope, and how to migrate requests, responses, authentication, and discovery where affected. Publish a contract for the new version and verify that clients can select it explicitly. Serve the existing version alongside it through the applicable deprecation period and publish the retirement schedule.
