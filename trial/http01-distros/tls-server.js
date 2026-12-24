"use strict";
// Presents the certificate that is on disk when the agent connects.
const fs = require("node:fs");
const net = require("node:net");
const tls = require("node:tls");
const CERT = "/etc/lab-tls/site.pem";
const KEYS = "/opt/tokentimer-agent/state/keys";

function context() {
  const cert = fs.readFileSync(CERT);
  for (const name of fs.readdirSync(KEYS).filter((file) => file.endsWith(".key.pem"))) {
    try { return tls.createSecureContext({ cert, key: fs.readFileSync(`${KEYS}/${name}`) }); } catch { /* another certificate */ }
  }
  throw new Error("no matching key");
}
net.createServer((socket) => {
  socket.on("error", () => {});
  try {
    const secure = new tls.TLSSocket(socket, { isServer: true, secureContext: context() });
    secure.on("error", () => {});
    secure.on("secure", () => secure.end());
  } catch { socket.destroy(); }
}).listen(8443, "127.0.0.1");
