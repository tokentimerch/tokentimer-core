# Verify the Windows agent archive

Use 64-bit PowerShell on Windows Server 2019 or later with the built-in `tar.exe`. For [offline servers](#check-without-internet-access), check Windows trust first.

**Versions 0.21.0 through 0.23.0** shipped without `verify-agent.ps1`. Follow the guide for [0.21.0](https://github.com/tokentimerch/tokentimer-core/blob/v0.21.0/docs/certops/agent/install-windows.md), [0.21.1](https://github.com/tokentimerch/tokentimer-core/blob/v0.21.1/docs/certops/agent/install-windows.md), [0.22.0](https://github.com/tokentimerch/tokentimer-core/blob/v0.22.0/docs/certops/agent/windows/verify-archive.md) or [0.23.0](https://github.com/tokentimerch/tokentimer-core/blob/v0.23.0/docs/certops/agent/windows/verify-archive.md). Once a later release supplies a signed script, you can also use it to verify these four releases.

<a id="check-a-signed-package"></a>
<a id="check-versions-0210-to-0230"></a>

## Check the package

**1. Download the files.** Create a new folder that other users cannot change, such as one in your own Downloads folder. Download these files from the GitHub Release into it:

- `verify-agent.ps1` from a release that supplies the signed script
- `tokentimer-agent-X.Y.Z.tgz` and `tokentimer-agent-X.Y.Z.tgz.sha256`
- `windows-authenticode.json`
- for releases after 0.23.0, `tokentimer-agent-X.Y.Z.inventory.json` and `tokentimer-agent-X.Y.Z.inventory.json.p7`

For a prerelease, sign in to GitHub and download the `agent-release-attempt-N` artifact of its release run. Use the version in the archive name, which can differ from a beta tag.

**2. Check who signed the script.** Open 64-bit PowerShell as administrator in that folder:

```powershell
Get-AuthenticodeSignature .\verify-agent.ps1 | Format-List Status, SignerCertificate
```

The status must be `Valid` and the subject must start with `CN=Tokentimer Sàrl`. Otherwise stop. Check [offline trust](#check-without-internet-access) and repeat this step. Never run a script with a different signer or an invalid signature. You can also right-click the file and open **Properties → Digital Signatures**. An end date in the past is normal: the signature has a time stamp from when the certificate was valid.

**3. Run the script** with the version you downloaded:

```powershell
.\verify-agent.ps1 -Version X.Y.Z
```

```text
TokenTimer agent 0.24.0
  OK    The package matches its checksum
  OK    The signed file list belongs to this package
  OK    All 145 files match the file list
  OK    All 15 programs and scripts have a valid signature
  OK    Tokentimer Sàrl signed them
  OK    The file list has the same signer
  OK    The signature receipt matches these programs and scripts

Ready to install. Next:
  cd "C:\Program Files\TokenTimerAgentPackage-0.24.0\package"
```

Only administrators can change files in this new folder. If a check fails, the script shows `STOP`, the file and what to do. It then removes what it extracted. Do not install that package.

## If Windows asks or refuses

- **It asks whether to run software from this untrusted publisher.** This is normal for a script downloaded with a browser, or if your policy is `AllSigned`. Check that the name is Tokentimer Sàrl, then choose **Run once** in your language.
- **It says that running scripts is disabled.** The execution policy blocks every script. To allow signed scripts in this window only, run `Set-ExecutionPolicy -Scope Process RemoteSigned`. If Group Policy sets the policy, ask its administrator.
- **The script stops because of a security policy.** App Control or AppLocker restricts it. Its administrator must allow scripts signed by Tokentimer Sàrl. The agent is [not qualified with these policies yet](setup.md#choose-a-host).

<a id="offline-checks-and-refusals"></a>
<a id="extract-into-a-protected-directory"></a>

## Check without internet access

Copy all the files together. Before checking the script, ask your administrator to confirm that the local computer trusts `Microsoft Identity Verification Root Certificate Authority 2020`. If missing, obtain it from the [Microsoft PKI repository](https://www.microsoft.com/pkiops/docs/repository.htm) on a connected machine. Have your administrator verify and distribute it through your approved trust policy. Repeat the signature check on the server.

## Check a package with bundled Node.js

[Not published yet](setup.md#package-availability). The steps are the same. Download `verify-agent.ps1` and the `.tgz`, `.cdx.json`, `.inventory.json` and `.inventory.json.p7` files whose names start with `tokentimer-agent-X.Y.Z-windows-amd64`. Keep them in a separate download folder from the generic package. Both use the same extraction folder for a version. To switch packages, first finish any installation and preserve the exact package needed for repair. Remove only the checked `TokenTimerAgentPackage-X.Y.Z` folder under Program Files once it is no longer in use. Keep the installed `TokenTimerAgent` folder and its state.

## Install manually

For the generic package, [prepare the configuration](setup.md#prepare-configjson) first. [Install](../install-windows.md#install) from the folder that the script shows. For bundled Node.js, follow the [bundled package requirements](setup.md#package-availability).
