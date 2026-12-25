// Kept apart from db.js: the logger needs this classification, but loading
// db.js reads the root .env file, may print to stdout, and creates a pool.
const refusedConnections = new WeakSet();

export function recordConnectionFailure(error) {
  if (error?.code === "ECONNREFUSED") refusedConnections.add(error);
}

export function databaseFailureMetadata(error) {
  return refusedConnections.has(error)
    ? { failureCode: "DB_CONNECTION_REFUSED" }
    : {};
}
