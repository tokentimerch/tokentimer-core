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
const signedVersion = '0.24.0';
const archive = `tokentimer-agent-${signedVersion}.tgz`;
const inventory = `tokentimer-agent-${signedVersion}.inventory.json`;
const files = [
  'verify-agent.ps1',
  archive,
  `${archive}.sha256`,
  'windows-authenticode.json',
  inventory,
  `${inventory}.p7`,
];
const base = `https://github.com/tokentimerch/tokentimer-core/releases/download/v${signedVersion}`;

describe('Windows package command', () => {
  it('offers the verification script and every file it needs from the same release', () => {
    expect(
      buildWindowsPackageLinks(signedVersion).map(link => link.url)
    ).toEqual(files.map(file => `${base}/${file}`));
  });

  it.each(['0.21.0', '0.21.1', '0.22.0', '0.23.0'])(
    'uses the published assets and guide for %s',
    version => {
      const file = `tokentimer-agent-${version}.tgz`;
      const legacy = buildWindowsPackageSteps(version);
      const expected = [file, `${file}.sha256`, 'windows-authenticode.json'];
      const root = `https://github.com/tokentimerch/tokentimer-core`;
      expect(buildWindowsPackageLinks(version).map(link => link.url)).toEqual(
        expected.map(name => `${root}/releases/download/v${version}/${name}`)
      );
      const guide = version.startsWith('0.21.')
        ? 'install-windows.md'
        : 'windows/verify-archive.md';
      expect(legacy.guide).toBe(
        `${root}/blob/v${version}/docs/certops/agent/${guide}`
      );
      expect(legacy.checksum).toContain('Get-FileHash');
      expect(legacy.checksum).toContain("throw 'Checksum mismatch'");
      expect(legacy.folder).toBe(
        `$env:ProgramFiles\\TokenTimerAgentPackage-${version}`
      );
      expect(buildPackageCommand('windows', version)).not.toMatch(
        /verify-agent|inventory\.json/
      );
    }
  );

  it('downloads all signed release files from one URL and stops on errors', () => {
    expect(
      buildWindowsPackageSteps(signedVersion).download.split('\n')
    ).toEqual([
      `$release = '${base}'`,
      '$files = @(',
      ...files.map(file => `  '${file}'`),
      ')',
      'foreach ($file in $files) { Invoke-WebRequest "$release/$file" -OutFile $file -UseBasicParsing -ErrorAction Stop }',
    ]);
  });

  windowsIt('downloads the same files with PowerShell', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-pkg-'));
    try {
      const stub =
        'function Invoke-WebRequest { [CmdletBinding()] param($Uri, $OutFile, [switch]$UseBasicParsing) "$Uri > $OutFile" }\n';
      const result = spawnSync(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          stub + buildWindowsPackageSteps(signedVersion).download,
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
    const steps = buildWindowsPackageSteps(signedVersion);
    expect(Object.keys(steps)).toEqual([
      'download',
      'checkSigner',
      'checkPackage',
    ]);
    expect(steps.checkSigner).toBe(
      'Get-AuthenticodeSignature .\\verify-agent.ps1 | Format-List Status, SignerCertificate'
    );
    expect(steps.checkPackage).toBe(
      `.\\verify-agent.ps1 -Version ${signedVersion}`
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
