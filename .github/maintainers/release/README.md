# Release Core

1. Merge the reviewed release PR and wait for **CI** from the push on `main`
   to pass at the exact candidate SHA.
2. Dispatch **Sign and verify the Windows agent release** on `main` with that
   SHA. Approve `windows-agent-signing` and complete the
   [Windows verification before tagging](#verify-windows-files-before-tagging).
3. Use the verified run's signed annotated tag commands. Verify each signature
   locally and confirm GitHub marks the tag verified before publication. For an
   RC, push its matching tag and verify the images, chart and agent evidence in
   **Release**. For a
   stable release, push the beta first and verify the same evidence, then push
   the stable tag at the same SHA with the same artifact reference.
4. For a stable release, verify the published artifacts, edit the description
   manually, then run **Notify Discord on release** once with the stable tag.

An RC uses its own signed archive at the matching RC package version.
Prerelease tags publish versioned images and chart without a GitHub Release.

## Update the guided install version

When changing `packages/agent/package.json`, update `AGENT_PACKAGE_VERSION`
and, if the Node.js engine range changes, `AGENT_NODE_RANGE` in
[`agentRelease.js`](../../../apps/dashboard/src/components/onboarding/agentRelease.js).
Run `pnpm --filter @tokentimer/dashboard exec vitest run tests/unit/onboardingCertopsAgentSteps.test.jsx`
to check that both download commands match the package.

## Verify Windows files before tagging

For every RC and stable candidate, require the independent Windows `verify`
job in [the signing workflow](../../workflows/windows-agent-release-signing.yml)
to pass. It checks the signed archive SHA-256 before extraction, requires the
[expected executable and script inventory](../../../scripts/windows-signing-targets.cjs)
and verifies each embedded Authenticode signature, trusted publisher profile
and issuer, and SHA-256 RFC 3161 timestamp.

Open `windows-authenticode.json` in `agent-signed-release-attempt-N` from that
successful signing attempt. Require `status: passed` and match `sourceSha`, `version`, `runId`,
`runAttempt` and `archiveSha256` to the candidate and signing summary.
The receipt records the SHA-256 and publisher certificate fingerprint for each
file. Use the summary's `Windows-Agent-Artifact` annotation for the verified
artifact. Hold the tag if evidence is missing, a signature fails, or any
identity or digest differs. For a stable rehearsal and final tag, reuse the
same verified bytes. A changed candidate requires fresh verification.

If the release includes a bundled runtime and a standalone launcher, qualify
that exact pair separately before publishing either asset. Verify the launcher's
SHA-256 and timestamped publisher signature before execution, the bundled
Node.js binary against its approved upstream digest and signature, and the
archive and SBOM against the publisher-signed inventory. Exercise the supported
Windows installation with that pair. The current publisher withholds these
assets pending final qualification. Pilot evidence applies only to the bytes tested.

## Verify a published release

For each component, download the `release-image-security-<component>-attempt-N`
artifact from its successful job attempt and extract it into
`release-image-security-<component>`. Compare the live tags with those
digests and verify the signatures against the specific Release workflow tag.

```bash
set -e
tag=vX.Y.Z
for component in api dashboard worker k8s-controller; do
  image="ghcr.io/tokentimerch/tokentimer-core-$component"
  digest="$(docker buildx imagetools inspect "$image:${tag#v}" --format '{{.Manifest.Digest}}')"
  test "$digest" = "$(cat "release-image-security-$component/release-image.digest")"
  cosign verify --certificate-identity "https://github.com/tokentimerch/tokentimer-core/.github/workflows/release.yml@refs/tags/$tag" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$image@$digest"
done
```

Pull the chart with `helm pull oci://ghcr.io/tokentimerch/charts/tokentimer --version X.Y.Z`.
Compare its OCI digest with the publication log and check the chart's image
tags. Download the agent `.tgz` and `.sha256` together and run
`sha256sum -c ./*.sha256` in their download directory before extraction. Match
the archive digest to `windows-authenticode.json` attached to the stable release.
For a prerelease, use the receipt in `agent-native-verification-attempt-N` from
the successful agent packaging job. Follow the
[Windows verification steps](../../../docs/certops/agent/install-windows.md#verify-the-archive).

## Recover a failed run

Open the summary of the signing or **Release** run. For a CI block, follow
the exact push run link and wait or retry that run after a transient failure.
Upgrade CI retries use the original `core-upgrade-baseline` artifact.
If a previously saved baseline is gone, validate a new candidate.
For a SHA or tag mismatch, check the reviewed commit and original tag. Then
rerun failed release jobs on the original tag. Publication stages recheck the
tag and reuse only identical versioned images and chart bytes. After a
transient failure, compare existing publications against the retained
digests and rerun the failed jobs.
If their input artifacts expired, rerun the full workflow only after that
check. The signed agent artifact pinned by a tag is required on every attempt.
Retry the signing workflow with all jobs before creating a tag. If a tag's
pinned artifact expired or its digest conflicts, qualify a new version.
If a beta needs a code fix, use the next unused `-beta.N` for the newly
verified SHA and signing artifact.

If GitHub Release creation failed, use `gh release view vX.Y.Z --json
isDraft,assets` to check the current state. If the release is absent, rerun
the failed job. If there is a draft, the job stops for operator review. Verify
or finish attaching the approved assets before publishing the draft.
For a published release with the correct assets, edit the notes. Recover a
missing or incorrect immutable asset with a new version. Deleting a
published release cannot free its tag for reuse.

## Publish development images

Dispatch **Publish Images** from `main`. Set `source_ref` to a fully qualified
branch or tag ref to build another source. The workflow pins the resolved
commit and emits a SHA tag and a `debug-ref-*` tag. It accepts an optional
`staging-*` or `debug-*` tag. A failed-job rerun reuses the validated commit.
Running the entire workflow again resolves `source_ref` again. The release
workflow owns versioned images. Each release tag has its own concurrency
group, and Helm publication shares a lock for Artifact Hub metadata.
Manual runs share a separate lock for staging aliases. If GitHub replaces a
pending request, rerun it after the active publisher finishes.
