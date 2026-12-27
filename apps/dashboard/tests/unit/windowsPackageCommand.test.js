import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  buildInstallCommand,
  buildPackageCommand,
  buildWindowsPackageLinks,
  buildWindowsPackageSteps,
  WINDOWS_INSTALLER,
} from '../../src/components/onboarding/certopsConfig.js';
import { AGENT_PACKAGE_VERSION } from '../../src/components/onboarding/agentRelease.js';

// verify-agent.ps1 itself runs in scripts/windows-package-guide.test.ps1.
const root = path.resolve(import.meta.dirname, '../../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const windowsIt = process.platform === 'win32' ? it : it.skip;
const archive = `tokentimer-agent-${AGENT_PACKAGE_VERSION}.tgz`;
const inventory = `tokentimer-agent-${AGENT_PACKAGE_VERSION}.inventory.json`;
const files = [
  'verify-agent.ps1',
  archive,
  `${archive}.sha256`,
  'windows-authenticode.json',
  inventory,
  `${inventory}.p7`,
];
const base = `https://github.com/tokentimerch/tokentimer-core/releases/download/v${AGENT_PACKAGE_VERSION}`;

describe('Windows package command', () => {
  it('offers the verification script and every file it needs from the same release', () => {
    expect(buildWindowsPackageLinks().map(link => link.url)).toEqual(
      files.map(file => `${base}/${file}`)
    );
  });

  windowsIt('downloads the same files with PowerShell', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-pkg-'));
    try {
      const stub =
        'function Invoke-WebRequest { param($Uri, $OutFile, [switch]$UseBasicParsing) "$Uri > $OutFile" }\n';
      const result = spawnSync(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          stub + buildWindowsPackageSteps().download,
        ],
        { encoding: 'utf8', timeout: 20000, windowsHide: true, cwd: dir }
      );
      expect(result.stderr).toBe('');
      expect(result.stdout.trim().split(/\r?\n/)).toEqual(
        files.map(file => `${base}/${file} > ${file}`)
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('checks the signature of the script before it runs', () => {
    const steps = buildWindowsPackageSteps();
    expect(Object.keys(steps)).toEqual([
      'download',
      'checkSigner',
      'checkPackage',
    ]);
    expect(steps.checkSigner).toBe(
      'Get-AuthenticodeSignature .\\verify-agent.ps1 | Format-List Status, SignerCertificate'
    );
    expect(steps.checkPackage).toBe(
      `.\\verify-agent.ps1 -Version ${AGENT_PACKAGE_VERSION}`
    );
    const guide = read('docs/certops/agent/windows/verify-archive.md');
    for (const step of ['checkSigner', 'checkPackage']) {
      expect(guide).toContain(buildWindowsPackageSteps('X.Y.Z')[step]);
    }
  });

  it('installs only from the folder that the script creates after its checks', () => {
    expect(WINDOWS_INSTALLER).toBe(
      `& "$env:ProgramFiles\\TokenTimerAgentPackage-${AGENT_PACKAGE_VERSION}\\package\\scripts\\install-agent.ps1"`
    );
    expect(read('scripts/verify-agent.ps1')).toContain(
      '$FinalFolder = "$env:ProgramFiles\\TokenTimerAgentPackage-$Version"'
    );
    const command = buildInstallCommand({
      os: 'windows',
      apiUrl: 'https://tt.example.com',
      workspaceId: '11111111-2222-4333-8444-555555555555',
    });
    expect(command.startsWith(WINDOWS_INSTALLER)).toBe(true);
  });

  it('offers no bundled or launcher command', () => {
    expect(buildPackageCommand('windows')).not.toMatch(
      /bundled|windows-amd64|launcher|Read-Host|ttboot_|Bypass/i
    );
  });
});
