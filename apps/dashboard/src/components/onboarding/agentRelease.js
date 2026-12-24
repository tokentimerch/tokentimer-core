// The agent package this guide installs. A test keeps this equal to
// packages/agent/package.json, so the guide cannot drift from the release.
export const AGENT_PACKAGE_VERSION = '0.23.0';

// From this release on, TokenTimer signs a list of every file in the Windows
// archive, and the Windows commands refuse a release without it.
export const FIRST_SIGNED_INVENTORY_VERSION = '0.24.0';
export const hasSignedInventory = version =>
  version
    .split('-')[0]
    .localeCompare(FIRST_SIGNED_INVENTORY_VERSION, 'en', { numeric: true }) >=
  0;

// Present in every TokenTimer signing certificate. A test keeps this equal to
// the ID in docs/certops/agent/windows/verify-archive.md.
export const WINDOWS_PUBLISHER_ID =
  '1.3.6.1.4.1.311.97.535276256.465549240.620995232.62959730';

// The Node.js range the agent declares in its engines field. Operators install
// a supported major (22 or 24) that falls inside it.
export const AGENT_NODE_RANGE = '>=22.0.0 <25.0.0';

export const AGENT_RELEASE_BASE =
  'https://github.com/tokentimerch/tokentimer-core/releases/download';
