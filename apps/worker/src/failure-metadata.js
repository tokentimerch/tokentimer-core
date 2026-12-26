// Describes a failure for the logs without its message, which can hold a
// provider response, a URL or a recipient. Kept apart from db.js: the logger
// needs this module, but loading db.js reads the root .env file, may print to
// stdout, and creates a pool.
const refusedConnections = new WeakSet();

// PostgreSQL (28P01), Node.js and SMTP (ENOTFOUND), TLS (CERT_HAS_EXPIRED),
// TokenTimer (WEBHOOK_INVALID_URL) and Twilio (20003) codes.
const CODE_RE = /^(?:[0-9A-Z]{5}|\d{1,6}|E[A-Z0-9]{2,30}|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)$/;
const FRAME_RE = /^\s+at .*?((?:apps|packages)\/(?:[\w.@-]+\/)*[\w.-]+\.[cm]?js:\d+):\d+\)?$/;

export function recordConnectionFailure(error) {
  if (error?.code === "ECONNREFUSED") refusedConnections.add(error);
}

function failureLocation(error) {
  // Skip the message: it is untrusted and can imitate a stack frame.
  const header = `${error.name}: ${error.message}`;
  const stack = String(error.stack || "");
  if (!stack.startsWith(header)) return undefined;
  for (const line of stack.slice(header.length).split("\n")) {
    if (line.includes("node_modules")) continue;
    const frame = FRAME_RE.exec(line.replaceAll("\\", "/"));
    if (frame) return frame[1];
  }
  return undefined;
}

// Accepts a thrown error or a failed { code, status } provider result.
export function failureMetadata(failure) {
  const metadata = {};
  if (refusedConnections.has(failure)) {
    metadata.failureCode = "DB_CONNECTION_REFUSED";
  }
  if (failure instanceof Error) {
    metadata.errorType = failure.constructor.name;
    const location = failureLocation(failure);
    if (location) metadata.location = location;
  }
  // Nodemailer (originalCode) and webhook-safety (causeCode) replace the network
  // or TLS code with a general one, so read the kept code first.
  const code = [failure?.originalCode, failure?.causeCode, failure?.code, failure?.cause?.code]
    .map((value) => String(value ?? ""))
    .find((value) => value.length <= 60 && CODE_RE.test(value));
  if (code) metadata.errorCode = code;
  const statusCode = [failure?.responseCode, failure?.status].find(Number.isInteger);
  if (statusCode) metadata.statusCode = statusCode;
  return metadata;
}
