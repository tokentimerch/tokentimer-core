import { observedRevocationDescriptor } from './certopsFormat.js';

/**
 * What each reason code means and what to do next. The codes come from
 * packages/contracts/certops/observed-revocation-reasons.json; a unit test
 * keeps this list complete.
 */
export const REVOCATION_REASONS = {
  monitoring_disabled: {
    title: 'Revocation checks are turned off',
    cause: 'The agent configuration turns these checks off.',
    action:
      'Select Review addresses, then turn on Check revocation on this agent. Approving a new address also turns it on.',
  },
  origins_not_configured: {
    title: 'No address approved',
    cause:
      'Revocation checks are turned on, but the agent may not contact any address yet.',
    action:
      'Select Review addresses, then approve the addresses you recognize.',
  },
  origin_not_allowed: {
    title: 'Address not approved',
    cause:
      'The certificate or its CA chain advertises an address that the agent may not contact.',
    action:
      'Select Review addresses, then approve the address if you recognize it.',
  },
  responder_unreachable: {
    title: 'Server unreachable',
    cause: 'The agent could not connect to an approved address in time.',
    action:
      'From the agent host, check DNS, the firewall, and that the CRL or OCSP server is running.',
  },
  responder_address_denied: {
    title: 'Address refused for safety',
    cause:
      'The approved name resolves to a loopback, link-local, or metadata address, which the agent never contacts.',
    action: 'Correct the DNS record, or stop approving this address.',
  },
  responder_redirected: {
    title: 'Server sent a redirect',
    cause:
      'The agent does not follow redirects, because they could lead to an address you did not approve.',
    action:
      'Ask the CA administrator to publish the CRL or OCSP response at the address in the certificate, without a redirect.',
  },
  responder_http_error: {
    title: 'Server returned an error',
    cause: 'An approved address answered with an HTTP error.',
    action:
      'Open the server logs and check that the CRL or OCSP service is published at this address.',
  },
  responder_tls_untrusted: {
    title: 'Server certificate not trusted',
    cause:
      'The HTTPS certificate of an approved address could not be verified on the agent host.',
    action:
      'Renew or correct that certificate, or install its CA in the trust store of the agent host.',
  },
  response_too_large: {
    title: 'Response too large',
    cause: 'The response exceeds the size limit that protects the agent.',
    action: 'Ask the CA administrator for OCSP or for a smaller CRL.',
  },
  response_stale: {
    title: 'Response out of date',
    cause: 'The server returned a response past its next update time.',
    action:
      'Publish a new CRL or OCSP response from the CA, then check the clock of the agent host.',
  },
  response_invalid: {
    title: 'Response could not be verified',
    cause:
      'The response is malformed, or the issuing CA did not sign it correctly.',
    action:
      'Check that the server publishes the CRL or OCSP response of the CA that issued this certificate.',
  },
  responder_unknown_status: {
    title: 'Certificate unknown to the server',
    cause: 'The OCSP server does not know this certificate.',
    action:
      'Check that the OCSP server is configured for the CA that issued this certificate.',
  },
  unsupported_format: {
    title: 'Format not supported',
    cause:
      'The CA offers only an address or a format that the agent cannot check, such as LDAP or a partitioned CRL. Let’s Encrypt and Google Trust Services offer only partitioned CRLs.',
    action:
      'For a private CA, publish a complete HTTP CRL or an OCSP address. For a public CA, leave the agent as it is: no setting changes this result.',
  },
  no_endpoint_published: {
    title: 'No address in the certificate',
    cause:
      'The certificate or a CA above it lists neither a CRL nor an OCSP address.',
    action:
      'Add a CRL or OCSP address to the CA configuration. New certificates will include it.',
  },
  chain_untrusted: {
    title: 'Chain not trusted',
    cause:
      'The agent could not link this certificate to a CA trusted on its host.',
    action:
      'Install the root CA on the agent host, or list it in trustAnchorFiles.',
  },
  chain_unavailable: {
    title: 'CA certificates unavailable',
    cause:
      'The agent could not read its trusted CAs, or an intermediate CA is missing.',
    action:
      'Check that trustAnchorFiles and intermediateFiles exist and that the agent can read them.',
  },
  chain_ambiguous: {
    title: 'Several CA chains found',
    cause:
      'The certificate leads to more than one trusted CA, for example through a cross-signed CA. The agent checks only an unambiguous chain.',
    action:
      'For a private CA, remove the cross-signed CA certificate from the certificate file, intermediateFiles, or the CA store of the agent host. For a public CA, keep it: some clients need it, and renewals restore it.',
  },
  trust_limits_exceeded: {
    title: 'Too many CA certificates',
    cause:
      'The agent host supplies more CA certificates than the agent accepts for one check.',
    action:
      'Remove the CA certificates you do not need from trustAnchorFiles, intermediateFiles, and the trust store of the agent host.',
  },
  verification_failed: {
    title: 'Check could not run',
    cause: 'The verification program did not return a result.',
    action: 'Check that the installation is complete, then restart the agent.',
  },
  observation_invalid: {
    title: 'Report not usable',
    cause: 'The last report from the agent was incomplete or inconsistent.',
    action:
      'Check the clock of the agent host and update the agent, then restart it to start a scan.',
  },
  reason_not_reported: {
    title: 'No reason reported',
    cause: 'The last check gave no result, and the agent did not say why.',
    action:
      'Update the agent to see the reason and the addresses that certificates advertise.',
  },
};

const CHECK_OUTDATED = {
  title: 'Last check out of date',
  cause:
    'The last signed response has expired, so it no longer proves anything.',
  action:
    'Check that the agent is running and can reach the approved addresses.',
};

const NEVER_REPORTED = {
  title: 'Not checked yet',
  cause: 'No agent has reported a revocation check for this certificate.',
  action:
    'Update the agent if it is older, then restart it. The agent scans its certificates when it starts.',
};

const STATE_CODES = {
  disabled: 'monitoring_disabled',
  not_configured: 'origins_not_configured',
  invalid_observation: 'observation_invalid',
};

/** An unknown code from a newer server is never presented as a result. */
export function describeRevocationReason(code) {
  return Object.hasOwn(REVOCATION_REASONS, code || '')
    ? REVOCATION_REASONS[code]
    : REVOCATION_REASONS.reason_not_reported;
}

/** Time of a confirmed revocation that no later check has replaced, or null. */
export function lastKnownRevocationAt(result, now = Date.now()) {
  return observedRevocationDescriptor(result, now).label.startsWith(
    'Last known'
  )
    ? result.lastVerified.checkedAt
    : null;
}

/**
 * Explains why a certificate has no current revocation verdict. Returns null
 * only for a fresh good result or a confirmed revocation.
 */
export function explainRevocation(result, now = Date.now()) {
  if (!result) return { code: null, ...NEVER_REPORTED };
  if (['revoked', 'issuer_revoked'].includes(result.verdict)) return null;
  if (result.verdict === 'good') {
    if (Date.parse(result.checkedAt) > now)
      return {
        code: 'observation_invalid',
        ...REVOCATION_REASONS.observation_invalid,
      };
    return observedRevocationDescriptor(result, now).scheme === 'green'
      ? null
      : { code: 'check_outdated', ...CHECK_OUTDATED };
  }
  const code =
    result.reasonCode || STATE_CODES[result.verdict] || 'reason_not_reported';
  return { code, ...describeRevocationReason(code) };
}
