"use strict";

const { createHash, X509Certificate } = require("node:crypto");

// Disposable public certificate material, shared with the controlled-CA evidence tests.
const issuerB64 = "MIIBWDCCAQqgAwIBAgIBATAFBgMrZXAwKzEpMCcGA1UEAwwgRGlzcG9zYWJsZSBDb250cm9sbGVkIENBIEZpeHR1cmUwHhcNMjYxMjAyMTE0MzA5WhcNMjYxMjAzMTE0MzA5WjArMSkwJwYDVQQDDCBEaXNwb3NhYmxlIENvbnRyb2xsZWQgQ0EgRml4dHVyZTAqMAUGAytlcAMhAOdnqhhXEb5WLHNouEmgKE+HqfIsEAYzAhMj5ud2Gbf1o1MwUTAdBgNVHQ4EFgQUtrYPFH1LGU5Cyd3YnXOkYJ/Y1LYwHwYDVR0jBBgwFoAUtrYPFH1LGU5Cyd3YnXOkYJ/Y1LYwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQAilc5EsmQCRINqlBYMEd4M7qycAVx92h4srjcN9vcFxgElwudKR9dZ9yFcQl8f2RVofy8KGAO0Uf6Bh249+H4L";
const csrB64 = "MIHKMH4CAQAwSzFJMEcGA1UEAwxAY2VydG9wcy1hZGNzLTAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmLXN0b3JlLmV4YW1wbGUudGVzdDAqMAUGAytlcAMhADc/f8TsX1boZ59SXC+IlGhI0WoqkSrBTlSN9BpEth3HoAAwBQYDK2VwA0EAcgK+bmHZlpW/7QbrrlEtBjl0GIWGIaemUPxSIqZFcqLTxsYYvCvxdHD9ShzCiVaZ+AdnfL2Ld6CiGYo73+2EDw==";
const leafB64 = "MIIBZzCCARmgAwIBAgIBAjAFBgMrZXAwKzEpMCcGA1UEAwwgRGlzcG9zYWJsZSBDb250cm9sbGVkIENBIEZpeHR1cmUwHhcNMjYxMjAyMTE0MzA5WhcNMjYxMjAzMTE0MzA5WjBLMUkwRwYDVQQDDEBjZXJ0b3BzLWFkY3MtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYtc3RvcmUuZXhhbXBsZS50ZXN0MCowBQYDK2VwAyEANz9/xOxfVuhnn1JcL4iUaEjRaiqRKsFOVI30GkS2HcejQjBAMB0GA1UdDgQWBBTNCXaqdcprEMIZwAqvkaQo/baxUTAfBgNVHSMEGDAWgBS2tg8UfUsZTkLJ3didc6Rgn9jUtjAFBgMrZXADQQDhqWBWDaM5yd42xxZUlAB6slznrmJ6W74JNhlIOMMdgL+zZRH+VZ15naEXypdS1Zgzg3Msudfw2gNTGnhv2BIO";
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const csrDer = Buffer.from(csrB64, "base64");
const leafDer = Buffer.from(leafB64, "base64");
const campaign = {
  manifestSha256: "a".repeat(64), caCertificateSha256: sha256(Buffer.from(issuerB64, "base64")),
  caVmId: "12345678-0000-2222-4444-000000000001",
  subject: "certops-adcs-0123456789abcdef0123456789abcdef-store.example.test",
  notBeforeUnixMs: 100000, expiresUnixMs: 200000,
};
const caIdentity = {
  requestId: 2, csrSha256: sha256(csrDer), certificateSha256: sha256(leafDer),
  spkiSha256: sha256(new X509Certificate(leafDer).publicKey.export({ format: "der", type: "spki" })),
};
const inherited = {
  requestId: 1, commonName: "previous.example.test", requester: "previous", disposition: 20,
  requestSha256: "b".repeat(64), certificateSha256: "c".repeat(64),
  requestDerB64: null, certificateDerB64: null,
};
const owned = {
  requestId: caIdentity.requestId, commonName: campaign.subject, requester: "TTQUAL\\tt-agent$", disposition: 20,
  requestSha256: caIdentity.csrSha256, certificateSha256: caIdentity.certificateSha256,
  requestDerB64: csrB64, certificateDerB64: leafB64,
};

function auditRequest(recordId, eventId, requestId = caIdentity.requestId) {
  const xml = `<Event><EventData><Data Name="RequestId">${requestId}</Data></EventData></Event>`;
  return { recordId: String(recordId), eventId, requestId, xml, xmlSha256: sha256(xml) };
}

function snapshot(phase, rows, records = []) {
  const startedUnixMs = phase === "before" ? 110000 : 120000;
  return {
    schema: "certops-adcs-store-controlled-ca-snapshot-v1", phase,
    manifestSha256: campaign.manifestSha256, subject: campaign.subject,
    startedUnixMs, observedUnixMs: startedUnixMs + 200,
    ca: {
      config: "tt-ca.lab.certops.test\\TTQualificationRoot", vmId: campaign.caVmId,
      certificateDerB64: issuerB64, pid: 1400, creationFileTime: "134295823317869542",
    },
    audit: {
      enabled: true, policyMask: 3, caFilter: 127, logCreatedFileTime: "134295814355410001",
      oldestRecordId: "7", afterRecordId: "40", throughRecordId: String(40 + records.length), records,
    },
    rows: [inherited, ...rows],
  };
}

function proofOnlyCaCuts(mutate = () => {}) {
  const data = {
    before: snapshot("before", [owned]),
    after: snapshot("after", [owned], [{ recordId: "41", eventId: 4688 }]),
    expected: { ...caIdentity },
    execution: { startedUnixMs: 111000, completedUnixMs: 119000 },
  };
  mutate(data);
  return {
    campaign, scenario: "proof-only", expected: data.expected, execution: data.execution,
    before: Buffer.from(JSON.stringify(data.before)), after: Buffer.from(JSON.stringify(data.after)),
  };
}

module.exports = { proofOnlyCaCuts, caIdentity, auditRequest };
