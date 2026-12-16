// The agent package this guide installs. A test keeps this equal to
// packages/agent/package.json, so the guide cannot drift from the release.
export const AGENT_PACKAGE_VERSION = '0.22.0-rc.1';

// The Node.js range the agent declares in its engines field. Operators install
// a supported major (22 or 24) that falls inside it.
export const AGENT_NODE_RANGE = '>=22.0.0 <25.0.0';

export const AGENT_RELEASE_BASE =
  'https://github.com/tokentimerch/tokentimer-core/releases/download';
