export const DNS_01 = 'dns-01';
export const HTTP_01 = 'http-01';
export const HTTP01_CAPABILITY = 'acme-http01-webroot-v1';

export const WEBROOT_NOT_DECLARED =
  'This agent has not declared a webroot for HTTP-01. The job waits until it does.';

export const EMPTY_VALIDATION = Object.freeze({
  challenge: DNS_01,
  dnsProvider: '',
  dnsZone: '',
  webrootRef: '',
});

/** Reads the domain validation settings of a stored renewal profile. */
export function validationFromProfile(renewalProfile) {
  const { challenge, dns } = renewalProfile || {};
  return {
    challenge: challenge?.type || DNS_01,
    dnsProvider: dns?.provider || '',
    dnsZone: dns?.zone || '',
    webrootRef: challenge?.webrootRef || '',
  };
}

/** Job payload fields. DNS-01 never sends a challenge type. */
export function validationPayload(validation) {
  const fields =
    validation.challenge === HTTP_01
      ? { challengeType: HTTP_01, webrootRef: validation.webrootRef }
      : { dnsZone: validation.dnsZone, dnsProvider: validation.dnsProvider };
  return Object.fromEntries(
    Object.entries(fields)
      .map(([name, value]) => [name, value.trim()])
      .filter(([, value]) => value)
  );
}

export function isValidationComplete(validation) {
  return Object.keys(validationPayload(validation)).length === 2;
}

/** HTTP-01 needs a Linux webroot. Like the API, an unknown platform is allowed. */
export function cannotServeHttp01(agent) {
  return Boolean(agent?.platform) && agent.platform !== 'linux';
}

/** True only for a known agent: without one, there is nothing to warn about. */
export function lacksWebroot(agent) {
  return (
    Boolean(agent) && !agent.declaredCapabilities?.includes(HTTP01_CAPABILITY)
  );
}

/** HTTP-01 cannot prove control of a wildcard name. */
export function hasWildcardConflict(validation, names) {
  return (
    validation.challenge === HTTP_01 &&
    names.some(name => String(name || '').includes('*'))
  );
}
