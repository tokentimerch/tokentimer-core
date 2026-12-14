import { HStack } from '@chakra-ui/react';
import { DocsLink } from './StepFrame.jsx';
import { CopyBlock } from './blocks.jsx';
import { DetailsSection } from './panels.jsx';
import { buildWindowsPackageLinks } from './certopsConfig.js';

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
        <CopyBlock
          label='Download the three release files'
          text={steps.download}
        />
      </DetailsSection>
    </>
  );
}

export function WindowsArchiveCheck({ steps }) {
  return (
    <DetailsSection summary='Show archive verification command'>
      <CopyBlock
        label='Verify the archive and extract'
        text={steps.verifyAndExtract}
      />
    </DetailsSection>
  );
}

export function WindowsSignatureCheck({ steps }) {
  return (
    <DetailsSection summary='Show signature verification command'>
      <CopyBlock label='Verify Windows signatures' text={steps.authenticode} />
    </DetailsSection>
  );
}
