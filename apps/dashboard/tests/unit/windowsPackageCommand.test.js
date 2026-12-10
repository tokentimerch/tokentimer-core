import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  buildPackageCommand,
  WINDOWS_AUTHENTICODE_CHECK,
} from '../../src/components/onboarding/certopsConfig.js';
import { AGENT_PACKAGE_VERSION } from '../../src/components/onboarding/agentRelease.js';

const windowsIt = process.platform === 'win32' ? it : it.skip;

// Runs the Windows command with a stubbed download that reports the URI it
// was asked for, so the test sees the exact archive the guide would fetch.
function runPackageCommand(cwd) {
  const stub = [
    "$ErrorActionPreference = 'Stop'",
    'function Invoke-WebRequest { param($Uri, $OutFile) throw "DOWNLOAD_REACHED $Uri" }',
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
  windowsIt('downloads only the 0.21.0 generic archive and its receipt', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-pkg-'));
    const result = runPackageCommand(dir);
    const out = result.stdout + result.stderr;
    expect(out).toContain(
      `DOWNLOAD_REACHED https://github.com/tokentimerch/tokentimer-core/releases/download/v${AGENT_PACKAGE_VERSION}/tokentimer-agent-${AGENT_PACKAGE_VERSION}.tgz`
    );
    expect(out).not.toMatch(/bundled|windows-amd64|launcher|Read-Host/i);
  });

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
