"use strict";
// Temporary branch only: notes when the test relay reads a request, and whether its sender is still there.
const at = () => new Date().toISOString().slice(11, 23);
const sockets = new WeakMap(), entries = [], gaps = [];
let nextSocket = 0, last = performance.now(), timer;
function request(incoming, response) {
  if (!timer) { timer = setInterval(() => { const now = performance.now(); if (now - last > 500) gaps.push(`${at()} blocked=${Math.round(now - last)}ms`); last = now; }, 50); timer.unref(); }
  const socket = incoming.socket;
  if (!sockets.has(socket)) { const known = { id: ++nextSocket, first: at() }; sockets.set(socket, known); socket.once("close", (failed) => { known.closed = at(); known.failed = failed; }); }
  const connection = sockets.get(socket);
  const entry = { at: at(), url: incoming.url.split("/").slice(-2).join("/"), socket: connection, delivered: null };
  entries.push(entry); if (entries.length > 4000) entries.shift();
  response.once("finish", () => { entry.finished = at(); });
  response.once("close", () => { entry.delivered = response.writableFinished && !entry.readerGone; });
  return (answer) => {
    entry.answered = at(); entry.status = answer.statusCode; entry.readerGone = socket.destroyed || Boolean(connection.closed);
    if (!/claim$/.test(entry.url)) return;
    const chunks = []; answer.on("data", (chunk) => chunks.push(chunk));
    answer.on("end", () => { try { const text = Buffer.concat(chunks).toString("utf8"), body = JSON.parse(text); entry.jobs = (body.jobs || body.body?.jobs || []).length; } catch { entry.jobs = "?"; } });
  };
}
const line = (entry) => `${entry.at} ${entry.url} s${entry.socket.id}(${entry.socket.first}${entry.socket.closed ? `,closed ${entry.socket.closed}${entry.socket.failed ? " error" : ""}` : ""}) -> ${entry.answered || "-"} ${entry.status || ""} jobs=${entry.jobs ?? ""} readerGone=${entry.readerGone} delivered=${entry.delivered}`;
const drop = (incoming, readAt) => entries.push({ at: readAt, url: incoming.url.split("/").slice(-2).join("/"), socket: sockets.get(incoming.socket) || { id: 0, first: "?" }, status: "DROPPED", readerGone: true, delivered: false });
module.exports = { drop, request, entries, gaps, line, at };
