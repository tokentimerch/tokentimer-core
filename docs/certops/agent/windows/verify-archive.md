# Verify the Windows agent archive

TokenTimer signs a script, `verify-agent.ps1`, that checks the package and extracts it only if everything is correct. It works for version 0.21.0 and later, also on a server without internet access.

<a id="check-a-signed-package"></a>
<a id="check-versions-0210-to-0230"></a>

## Check the package

**1. Download the files.** Create a new folder that other users cannot change, such as one in your own Downloads folder. Download these files from the GitHub Release into it:

- `verify-agent.ps1`: for a version before 0.24.0, take it from the latest release
- `tokentimer-agent-X.Y.Z.tgz` and `tokentimer-agent-X.Y.Z.tgz.sha256`
- `windows-authenticode.json`
- from version 0.24.0, `tokentimer-agent-X.Y.Z.inventory.json` and `tokentimer-agent-X.Y.Z.inventory.json.p7`

For a prerelease, take them from the `agent-release-attempt-N` artifact of its release run.

**2. Check who signed the script.** Open PowerShell as administrator in that folder:

```powershell
Get-AuthenticodeSignature .\verify-agent.ps1 | Format-List Status, SignerCertificate
```

The status must be `Valid` and the subject must start with `CN=Tokentimer Sàrl`. If not, delete the file and do not run it. You can also right-click the file and open **Properties → Digital Signatures**. An end date in the past is normal: the signature has a time stamp from when the certificate was valid.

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

- **It asks whether to run software from this untrusted publisher.** This is normal for a script downloaded with a browser, or if your policy is `AllSigned`. Check that the name is Tokentimer Sàrl, then choose **Run once** (`R`).
- **It says that running scripts is disabled.** The execution policy blocks every script. To allow signed scripts in this window only, run `Set-ExecutionPolicy -Scope Process RemoteSigned`. If Group Policy sets the policy, ask its administrator.
- **The script stops because of a security policy.** App Control or AppLocker restricts it. Its administrator must allow scripts signed by Tokentimer Sàrl. The agent is [not qualified with these policies yet](setup.md#choose-a-host).

<a id="offline-checks-and-refusals"></a>
<a id="extract-into-a-protected-directory"></a>

## Check without internet access

Copy the downloaded files to the server, then follow the same steps. The server must trust `Microsoft Identity Verification Root Certificate Authority 2020`, which Windows normally adds when it is online.

## Check a package with bundled Node.js

[Not published yet](setup.md#package-availability). The steps are the same. Download `verify-agent.ps1` and the `.tgz`, `.cdx.json`, `.inventory.json` and `.inventory.json.p7` files whose names start with `tokentimer-agent-X.Y.Z-windows-amd64`. Keep them in a separate folder from the generic package.

## Install manually

[Prepare the configuration](setup.md#prepare-configjson), then [run the installation commands](../install-windows.md#install) from the folder that the script shows.
