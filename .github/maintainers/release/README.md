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
artifact. The same artifact contains `.inventory.json` and `.inventory.json.p7`,
which cover the archive and every packaged file, and the signed
[`verify-agent.ps1`](../../../scripts/verify-agent.ps1) that administrators run.
A release without them fails.
Before tagging, follow the [published check](../../../docs/certops/agent/windows/verify-archive.md#check-the-package)
on that artifact in elevated Windows PowerShell 5.1 and PowerShell 7 sessions.
It must end with `Ready to install.` Delete the checked folder between the two runs.
Hold the tag if evidence is missing, a signature fails, or any
identity or digest differs. For a stable rehearsal and final tag, reuse the
same verified bytes. A changed candidate requires fresh verification.

## Qualify the Windows package with bundled Node.js

`WINDOWS_BUNDLE_PUBLICATION` in [release.yml](../../workflows/release.yml) keeps
this package out of releases. Signing, all three installations and the release
tag must use the same `main` commit and the same bytes, so do not merge anything
to `main` during these steps:

1. Before enabling publication, verify that the download instructions identify
   the [fixed state path](../../../docs/certops/agent/dns/configuration.md#state-paths-for-acmesh)
   and recommend the acme.sh version qualified on Windows.
   Merge the reviewed change that sets the value to `enabled` and announces the
   download. From then on, a release without a qualified package fails.
2. After its push CI passes, run the [signing workflow](../../workflows/windows-agent-bundled-signing.yml)
   and approve the `windows-agent-signing` environment:

   ```bash
   sha="$(gh api repos/tokentimerch/tokentimer-core/commits/main --jq .sha)"
   gh workflow run windows-agent-bundled-signing.yml --ref main -f expected_main_sha="$sha"
   ```

3. From the signed commit, download the package with
   `gh run download <run> -n windows-bundle-signed-attempt-N -D candidate`. Copy
   `candidate`, `scripts/windows-bundle-acceptance.ps1` and
   `scripts/windows-bundle-control-plane.js` into one folder on a disposable
   Windows Server 2019 machine without Node.js. Add the signed `verify-agent.ps1`
   of the generic package to `candidate`. In an elevated Windows PowerShell
   session there, first follow the [published check](../../../docs/certops/agent/windows/verify-archive.md#check-a-package-with-bundled-nodejs)
   in `candidate`. It must end with `Ready to install.` Then run:

   ```powershell
   Unblock-File .\windows-bundle-acceptance.ps1, .\windows-bundle-control-plane.js
   $env:TT_WINDOWS_BUNDLE_DISPOSABLE_HOST = '1'
   powershell -ExecutionPolicy RemoteSigned -File .\windows-bundle-acceptance.ps1 -CandidateDirectory .\candidate -Version X.Y.Z -SourceCommit <sha> -ReportPath .\windows-2019.json
   [Convert]::ToBase64String([IO.File]::ReadAllBytes("$PWD\windows-2019.json")) | Set-Content -NoNewline -Encoding ascii .\windows-2019.txt
   ```

   The test must end with `== Report: passed`. Delete the machine afterwards.
4. Run the [qualification workflow](../../workflows/windows-agent-bundled-qualification.yml)
   with the identity from the signing summary. It repeats the installation on
   Windows Server 2022 and 2025. If a job fails, rerun all jobs together:

   ```bash
   gh workflow run windows-agent-bundled-qualification.yml --ref main \
     -f bundle_artifact='<run>/<attempt>/<artifact> sha256:<digest>' -f server_2019_report="$(cat windows-2019.txt)"
   ```

5. Put both `Windows-Bundle-*` lines from its summary in the signed release tag,
   below the `Windows-Agent-Artifact` line. Use `git tag -s vX.Y.Z <sha> -F tag.txt`
   and tag within 30 days, before the artifacts expire.

If a step fails, do not tag. A new commit needs a new signature and all three
installations again. CI with `native_windows_bundle` installs an unsigned package
from a reviewed branch before signing and never qualifies it.
The optional [IIS renewal workflow](../../workflows/windows-agent-bundled-acme-iis.yml)
renews one certificate with a local ACME server. Give it the signed identity from
`main`, or leave it empty for an unsigned package. It adds nothing to the tag.
The standalone launcher is not part of this package: it checks the publisher
certificate at the current time, and that certificate lasts three days.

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
