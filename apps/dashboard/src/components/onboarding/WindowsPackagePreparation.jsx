import { HStack } from '@chakra-ui/react';
import { DocsLink } from './StepFrame.jsx';
import { CopyBlock } from './blocks.jsx';
import { DetailsSection } from './panels.jsx';
import { buildWindowsPackageLinks } from './certopsConfig.js';
import { AGENT_PACKAGE_VERSION } from './agentRelease.js';

export function WindowsPackageDownloads({ steps }) {
  return (
    <>
      <HStack flexWrap='wrap' spacing={3} data-testid='windows-release-links'>
        {buildWindowsPackageLinks().map(link => (
          <DocsLink key={link.url} href={link.url}>
            {link.label}
          </DocsLink>
        ))}
      </HStack>
      <DetailsSection summary='Download with PowerShell instead'>
        <CopyBlock label='Download the release files' text={steps.download} />
      </DetailsSection>
    </>
  );
}

export const WINDOWS_DOWNLOAD_NOTE = `Install machine-wide Node.js 22 or 24 from a protected location. Download all the TokenTimer ${AGENT_PACKAGE_VERSION} files below into a new folder that other users cannot change, then open 64-bit PowerShell as administrator in that folder.`;

/** The checks before installation, in order, for both Windows entry points. */
export const windowsPackageChecks = steps =>
  steps.guide
    ? [
        {
          text: 'Check the archive checksum. Stop if PowerShell reports an error.',
          label: 'Check the checksum',
          command: steps.checksum,
        },
        {
          text: `Check the package with the guide for this version. Use ${steps.folder} as the protected extraction folder. Verify the receipt and all signatures before continuing.`,
          label: 'Windows verification guide for this release',
          href: steps.guide,
        },
      ]
    : [
        {
          text: 'Check who signed the verification script. Continue only if the status is Valid and the signer is Tokentimer Sàrl.',
          label: 'Check the script signature',
          command: steps.checkSigner,
        },
        {
          text: 'Check the package. Continue only if the script ends with "Ready to install". If it stops, do what it says.',
          label: 'Check the package',
          command: steps.checkPackage,
        },
      ];

export function WindowsPackageCheck({ check }) {
  return check.href ? (
    <DocsLink href={check.href}>{check.label}</DocsLink>
  ) : (
    <CopyBlock label={check.label} text={check.command} />
  );
}
