import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  buildPackageCommand,
  buildWindowsPackageLinks,
  buildWindowsPackageSteps,
  WINDOWS_AUTHENTICODE_CHECK,
} from '../../src/components/onboarding/certopsConfig.js';
import {
  AGENT_PACKAGE_VERSION,
  FIRST_SIGNED_INVENTORY_VERSION,
  hasSignedInventory,
  WINDOWS_PUBLISHER_ID,
} from '../../src/components/onboarding/agentRelease.js';

// The last release without a signed inventory. The complete commands for both
// kinds of release run in scripts/windows-package-guide.test.ps1.
const WITHOUT_INVENTORY = '0.23.0';

const windowsIt = process.platform === 'win32' ? it : it.skip;

// Runs the Windows command with a stubbed download that reports the URI it
// was asked for, so the test sees the exact archive the guide would fetch.
function runPackageCommand(cwd) {
  const stub = [
    "$ErrorActionPreference = 'Stop'",
    'function Invoke-WebRequest { param($Uri, $OutFile) [Console]::Out.WriteLine("DOWNLOAD_REACHED $Uri"); exit 17 }',
    '',
  ].join('\n');
  return spawnSync(
    'powershell.exe',
    [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      stub + buildPackageCommand('windows'),
    ],
    { encoding: 'utf8', timeout: 20000, windowsHide: true, cwd }
  );
}

// Runs only the signature check, from inside a package directory.
function runAuthenticodeCheck(root) {
  return spawnSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', WINDOWS_AUTHENTICODE_CHECK],
    {
      encoding: 'utf8',
      timeout: 20000,
      windowsHide: true,
      cwd: path.join(root, 'package'),
    }
  );
}

describe('Windows package command', () => {
  it('requires the signed inventory from its first release on', () => {
    expect(
      ['0.9.0', '0.21.0', '0.23.0', '0.23.10'].filter(hasSignedInventory)
    ).toEqual([]);
    for (const version of ['0.24.0-rc.1', '0.24.0', '0.100.0', '1.0.0']) {
      expect(hasSignedInventory(version)).toBe(true);
    }
    const guide = fs.readFileSync(
      path.resolve(
        import.meta.dirname,
        '../../../../docs/certops/agent/windows/verify-archive.md'
      ),
      'utf8'
    );
    expect(guide).toContain(`$publisherId = '${WINDOWS_PUBLISHER_ID}'`);
    expect(guide).toContain(`From version ${FIRST_SIGNED_INVENTORY_VERSION},`);
  });

  it('offers the inventory and its signature only where a release has them', () => {
    const files = version =>
      buildWindowsPackageLinks(version).map(link => link.url.split('/').at(-1));
    const names = version => [
      `tokentimer-agent-${version}.tgz`,
      `tokentimer-agent-${version}.tgz.sha256`,
      'windows-authenticode.json',
    ];
    expect(files(WITHOUT_INVENTORY)).toEqual(names(WITHOUT_INVENTORY));
    expect(buildPackageCommand('windows', WITHOUT_INVENTORY)).not.toMatch(
      /inventory/i
    );
    expect(files('0.24.0')).toEqual([
      ...names('0.24.0'),
      'tokentimer-agent-0.24.0.inventory.json',
      'tokentimer-agent-0.24.0.inventory.json.p7',
    ]);
    const steps = buildWindowsPackageSteps('0.24.0');
    expect(steps.download.match(/Invoke-WebRequest/g)).toHaveLength(5);
    // The inventory must cover the archive before anything is extracted.
    const describesArchive = steps.verifyAndExtract.indexOf(
      'The inventory describes another package'
    );
    expect(describesArchive).toBeGreaterThan(0);
    expect(describesArchive).toBeLessThan(
      steps.verifyAndExtract.indexOf('tar -xzf')
    );
    // Installation stays blocked until the publisher of every file is known.
    expect(steps.authenticode).toContain(WINDOWS_AUTHENTICODE_CHECK);
    expect(steps.authenticode.indexOf('Unexpected publisher')).toBeLessThan(
      steps.authenticode.indexOf('$global:TtSignatureVerified = $true')
    );
  });

  it('separates the three downloads, archive check and timestamped signatures', () => {
    const steps = buildWindowsPackageSteps(WITHOUT_INVENTORY);
    expect(steps.download.match(/Invoke-WebRequest/g)).toHaveLength(3);
    expect(steps.download).toContain(`$Version = '${WITHOUT_INVENTORY}'`);
    expect(
      steps.verifyAndExtract.indexOf('Signature receipt does not match')
    ).toBeLessThan(steps.verifyAndExtract.indexOf('tar -xzf'));
    expect(steps.verifyAndExtract).toContain('$LASTEXITCODE -ne 0');
    expect(steps.authenticode).toContain('Get-AuthenticodeSignature');
    expect(steps.authenticode).toContain('publisherSha256');
    expect(steps.authenticode).toContain('TimeStamperCertificate');
    expect(steps.authenticode).toContain('if (-not $TtArchiveVerified');
    expect(steps.authenticode).toContain('$TtVerifiedPackage');
    expect(steps.authenticode).toContain('$TtVerifiedReceiptHash');
  });

  windowsIt.each(['checksum', 'receipt'])(
    'stops before extraction if the %s check fails',
    problem => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-pkg-check-'));
      try {
        const archive = `tokentimer-agent-${WITHOUT_INVENTORY}.tgz`;
        const bytes = Buffer.from('synthetic archive');
        const hash = createHash('sha256').update(bytes).digest('hex');
        fs.writeFileSync(path.join(dir, archive), bytes);
        fs.writeFileSync(
          path.join(dir, archive + '.sha256'),
          problem === 'checksum' ? '0'.repeat(64) : hash
        );
        fs.writeFileSync(
          path.join(dir, 'windows-authenticode.json'),
          JSON.stringify({
            status: problem === 'receipt' ? 'failed' : 'passed',
            archiveSha256: hash,
            version: WITHOUT_INVENTORY,
          })
        );
        const command =
          "function Get-FileHash { param($Path, $Algorithm) $sha=[Security.Cryptography.SHA256]::Create(); try { @{ Hash = ([BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes((Resolve-Path $Path)))) -replace '-', '') } } finally { $sha.Dispose() } }\n" +
          "function tar { throw 'EXTRACTION_REACHED' }\n" +
          buildWindowsPackageSteps(WITHOUT_INVENTORY).verifyAndExtract;
        const result = spawnSync(
          'powershell.exe',
          ['-NoProfile', '-NonInteractive', '-Command', command],
          {
            encoding: 'utf8',
            timeout: 20000,
            windowsHide: true,
            cwd: dir,
          }
        );
        expect(result.status).not.toBe(0);
        expect(result.stderr).not.toContain('EXTRACTION_REACHED');
        expect(result.stderr).toContain(
          problem === 'checksum'
            ? 'Agent archive checksum mismatch'
            : 'Signature receipt does not match'
        );
        expect(fs.existsSync(path.join(dir, 'package'))).toBe(false);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  );

  windowsIt(
    'stops after a failed tar command and does not mark the archive verified',
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-pkg-tar-'));
      try {
        const archive = `tokentimer-agent-${WITHOUT_INVENTORY}.tgz`;
        const bytes = Buffer.from('synthetic archive');
        const hash = createHash('sha256').update(bytes).digest('hex');
        fs.writeFileSync(path.join(dir, archive), bytes);
        fs.writeFileSync(path.join(dir, archive + '.sha256'), hash);
        fs.writeFileSync(
          path.join(dir, 'windows-authenticode.json'),
          JSON.stringify({
            status: 'passed',
            archiveSha256: hash,
            version: WITHOUT_INVENTORY,
          })
        );
        const stub =
          "function Get-FileHash { param($Path, $LiteralPath, $Algorithm) if ($LiteralPath) { $Path=$LiteralPath }; $sha=[Security.Cryptography.SHA256]::Create(); try { @{ Hash = ([BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes((Resolve-Path $Path)))) -replace '-', '') } } finally { $sha.Dispose() } }\nfunction tar { $global:LASTEXITCODE=37 }\n";
        const result = spawnSync(
          'powershell.exe',
          [
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            stub + buildWindowsPackageSteps(WITHOUT_INVENTORY).verifyAndExtract,
          ],
          { encoding: 'utf8', timeout: 20000, windowsHide: true, cwd: dir }
        );
        expect(result.status).not.toBe(0);
        expect(result.stderr).toContain('Archive extraction failed');
        expect(fs.existsSync(path.join(dir, 'package'))).toBe(false);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  );

  windowsIt(
    'refuses the signature step before the archive was verified',
    () => {
      const result = spawnSync(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          buildWindowsPackageSteps(WITHOUT_INVENTORY).authenticode,
        ],
        { encoding: 'utf8', timeout: 20000, windowsHide: true }
      );
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain('Return to the exact package');
    }
  );
  windowsIt(
    'cannot continue to signatures after a failed archive check in the same session',
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-pkg-chain-'));
      try {
        const archive = `tokentimer-agent-${WITHOUT_INVENTORY}.tgz`;
        fs.writeFileSync(path.join(dir, archive), 'synthetic archive');
        fs.writeFileSync(path.join(dir, archive + '.sha256'), '0'.repeat(64));
        const stub =
          "function Get-FileHash { param($Path, $Algorithm) @{ Hash = '1' * 64 } }\nfunction tar { throw 'EXTRACTION_REACHED' }\n";
        const steps = buildWindowsPackageSteps(WITHOUT_INVENTORY);
        const command =
          stub +
          `try { ${steps.verifyAndExtract} } catch { 'ARCHIVE_BLOCKED' }\ntry { ${steps.authenticode} } catch { 'SIGNATURE_BLOCKED' }\nif ($TtSignatureVerified) { throw 'VERIFICATION_BYPASSED' }`;
        const result = spawnSync(
          'powershell.exe',
          ['-NoProfile', '-NonInteractive', '-Command', command],
          { encoding: 'utf8', timeout: 20000, windowsHide: true, cwd: dir }
        );
        expect(result.status).toBe(0);
        expect(result.stdout).toContain('ARCHIVE_BLOCKED');
        expect(result.stdout).toContain('SIGNATURE_BLOCKED');
        expect(result.stdout + result.stderr).not.toMatch(
          /EXTRACTION_REACHED|VERIFICATION_BYPASSED/
        );
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  );

  windowsIt.each(['folder', 'receipt'])(
    'refuses signatures when the verified %s changes',
    kind => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-pkg-binding-'));
      try {
        fs.mkdirSync(path.join(dir, 'package'));
        fs.writeFileSync(path.join(dir, 'windows-authenticode.json'), '{}');
        const differentFolder =
          kind === 'folder' ? "$global:TtVerifiedPackage += '-other'\n" : '';
        const stub =
          '$global:TtArchiveVerified=$true\n$global:TtVerifiedPackage=(Get-Location).Path\n' +
          differentFolder +
          "$global:TtVerifiedReceipt=(Resolve-Path ..\\windows-authenticode.json).Path\n$global:TtVerifiedReceiptHash='0'*64\nfunction Get-FileHash { param($LiteralPath,$Algorithm) @{Hash='1'*64} }\nfunction Get-AuthenticodeSignature { throw 'SIGNATURE_REACHED' }\n";
        const result = spawnSync(
          'powershell.exe',
          [
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            stub + buildWindowsPackageSteps(WITHOUT_INVENTORY).authenticode,
          ],
          {
            encoding: 'utf8',
            timeout: 20000,
            windowsHide: true,
            cwd: path.join(dir, 'package'),
          }
        );
        expect(result.status).not.toBe(0);
        expect(result.stderr).toContain(
          kind === 'folder'
            ? 'Return to the exact package'
            : 'The signature receipt changed'
        );
        expect(result.stdout + result.stderr).not.toContain(
          'SIGNATURE_REACHED'
        );
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  );

  windowsIt(
    'records the extracted folder and the checked receipt after successful extraction',
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-pkg-success-'));
      try {
        const archive = `tokentimer-agent-${WITHOUT_INVENTORY}.tgz`;
        const bytes = Buffer.from('synthetic archive');
        const hash = createHash('sha256').update(bytes).digest('hex');
        fs.writeFileSync(path.join(dir, archive), bytes);
        fs.writeFileSync(path.join(dir, archive + '.sha256'), hash);
        fs.writeFileSync(
          path.join(dir, 'windows-authenticode.json'),
          JSON.stringify({
            status: 'passed',
            archiveSha256: hash,
            version: WITHOUT_INVENTORY,
          })
        );
        const stub =
          "function Get-FileHash { param($Path,$LiteralPath,$Algorithm) if ($LiteralPath) { $Path=$LiteralPath }; $sha=[Security.Cryptography.SHA256]::Create(); try { @{ Hash=([BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes((Resolve-Path $Path)))) -replace '-', '') } } finally { $sha.Dispose() } }\nfunction tar { [IO.Directory]::CreateDirectory((Join-Path (Get-Location).Path 'package')) | Out-Null; $global:LASTEXITCODE=0 }\n";
        const checks =
          "\nif (-not $TtArchiveVerified -or $TtVerifiedPackage -cne (Get-Location).Path -or $TtVerifiedReceiptHash -ne (Get-FileHash -LiteralPath $TtVerifiedReceipt -Algorithm SHA256).Hash) { throw 'BINDING_MISSING' }; 'BINDING_RECORDED'";
        const result = spawnSync(
          'powershell.exe',
          [
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            stub +
              buildWindowsPackageSteps(WITHOUT_INVENTORY).verifyAndExtract +
              checks,
          ],
          { encoding: 'utf8', timeout: 20000, windowsHide: true, cwd: dir }
        );
        expect(result.status).toBe(0);
        expect(result.stdout).toContain('BINDING_RECORDED');
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  );

  windowsIt(
    'downloads only the current generic archive and its receipt',
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-pkg-'));
      try {
        const result = runPackageCommand(dir);
        expect(result.status).toBe(17);
        expect(result.stdout.trim()).toBe(
          `DOWNLOAD_REACHED https://github.com/tokentimerch/tokentimer-core/releases/download/v${AGENT_PACKAGE_VERSION}/tokentimer-agent-${AGENT_PACKAGE_VERSION}.tgz`
        );
        expect(result.stdout + result.stderr).not.toMatch(
          /bundled|windows-amd64|launcher|Read-Host/i
        );
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  );

  it('names the Windows command version and never an older one', () => {
    expect(buildPackageCommand('windows')).not.toContain('0.18.0');
    expect(buildPackageCommand('windows')).toContain(
      'Get-AuthenticodeSignature'
    );
    expect(buildPackageCommand('windows')).toContain(
      'windows-authenticode.json'
    );
  });

  it('offers no bundled or launcher command', () => {
    const cmd = buildPackageCommand('windows');
    expect(cmd).not.toMatch(
      /bundled|windows-amd64|launcher|Read-Host|ttboot_/i
    );
    expect(cmd).toContain(`$Version = '${AGENT_PACKAGE_VERSION}'`);
    expect(cmd).toContain('tokentimer-agent-$Version.tgz');
  });

  it('checks the archive checksum and the receipt before extracting', () => {
    const cmd = buildPackageCommand('windows');
    expect(cmd).toContain('windows-authenticode.json');
    expect(cmd).toContain(
      '$Actual = (Get-FileHash $Archive -Algorithm SHA256).Hash'
    );
    expect(cmd).toContain("'Agent archive checksum mismatch'");
    expect(cmd).toContain('$receipt.archiveSha256 -ine $Actual');
    expect(cmd).toContain('$receipt.version -ne $Version');
    // Nothing is extracted until the archive and receipt checks have run.
    expect(cmd.indexOf('Agent archive checksum mismatch')).toBeLessThan(
      cmd.indexOf('tar -xzf')
    );
    expect(cmd.indexOf('Signature receipt does not match')).toBeLessThan(
      cmd.indexOf('tar -xzf')
    );
    expect(cmd.indexOf('tar -xzf')).toBeLessThan(
      cmd.indexOf('Set-Location package')
    );
    expect(cmd.indexOf('Set-Location package')).toBeLessThan(
      cmd.indexOf('Get-AuthenticodeSignature')
    );
  });

  it('checks every program and script with its Authenticode signature', () => {
    expect(WINDOWS_AUTHENTICODE_CHECK).toContain(
      '..\\windows-authenticode.json'
    );
    expect(WINDOWS_AUTHENTICODE_CHECK).toContain('Get-AuthenticodeSignature');
    expect(WINDOWS_AUTHENTICODE_CHECK).toContain("'.exe', '.ps1'");
    expect(WINDOWS_AUTHENTICODE_CHECK).toContain('TimeStamperCertificate');
    expect(WINDOWS_AUTHENTICODE_CHECK).toContain(
      "'Missing signature evidence'"
    );
  });

  windowsIt('refuses a receipt that did not pass', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-sig-'));
    fs.mkdirSync(path.join(root, 'package'));
    fs.writeFileSync(
      path.join(root, 'windows-authenticode.json'),
      JSON.stringify({ status: 'failed', files: [] })
    );
    const result = runAuthenticodeCheck(root);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain('Missing signature evidence');
  });

  windowsIt(
    'refuses an unsigned program that the receipt does not list',
    () => {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-sig-'));
      fs.mkdirSync(path.join(root, 'package'));
      fs.writeFileSync(path.join(root, 'package', 'helper.ps1'), "'x'\n");
      fs.writeFileSync(
        path.join(root, 'windows-authenticode.json'),
        JSON.stringify({
          status: 'passed',
          files: [
            {
              path: 'other.ps1',
              sha256: '00',
              publisherSha256: '00',
            },
          ],
        })
      );
      const result = runAuthenticodeCheck(root);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain(
        'Unexpected file or invalid timestamped signature: helper.ps1'
      );
    }
  );
});
