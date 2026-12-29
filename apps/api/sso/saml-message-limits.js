"use strict";

// Room for a sign-in answer that lists a thousand groups.
const MAX_CHARACTERS = 1_000_000;
const MAX_ELEMENTS = 2_200;
const MAX_ELEMENT_NAMES = 100;
const MAX_ATTRIBUTES = 7_500;
const MAX_DEPTH = 50;

const SPACE = "[ \\t\\r\\n]";
const NAME = "[A-Za-z_][\\w.-]*(?::[A-Za-z_][\\w.-]*)?";
const REFERENCE = "&(?:amp|lt|gt|quot|apos|#\\d+|#x[\\da-fA-F]+);";
const VALUE = `"(?:[^"<&]|${REFERENCE})*"|'(?:[^'<&]|${REFERENCE})*'`;
const XML_PIECE = new RegExp(
  [
    "[^<&]+",
    REFERENCE,
    `</(?<ended>${NAME})${SPACE}*>`,
    `<(?<started>${NAME})(?:${SPACE}+${NAME}${SPACE}*=${SPACE}*(?:${VALUE}))*${SPACE}*(?<empty>/?)>`,
    "<!--[^]*?-->",
    "<!\\[CDATA\\[[^]*?\\]\\]>",
    "<\\?[^]*?\\?>",
  ].join("|"),
  "y",
);

/** True for one XML element of a reasonable size whose tags match. Runs in linear time. */
function isSimpleXml(xml) {
  const names = new Set();
  const open = [];
  let elements = 0;
  let attributes = 0;
  XML_PIECE.lastIndex = 0;
  while (XML_PIECE.lastIndex < xml.length) {
    const match = XML_PIECE.exec(xml);
    if (!match) return false;
    const { started, ended, empty } = match.groups;
    if (ended && open.pop() !== ended) return false;
    if (ended || !match[0].startsWith("<")) continue;
    // Comments and other markup count too.
    elements += 1;
    if (started) {
      if (names.size > 0 && open.length === 0) return false;
      if (!empty) open.push(started);
      names.add(started);
      attributes += match[0].split("=").length - 1;
    }
    if (elements > MAX_ELEMENTS || attributes > MAX_ATTRIBUTES) return false;
    if (names.size > MAX_ELEMENT_NAMES || open.length > MAX_DEPTH) return false;
  }
  return names.size > 0 && open.length === 0;
}

/**
 * passport-saml decodes and parses a message before it checks the signature, so
 * refuse here what no identity provider sends. The library still decides what an
 * accepted message says.
 */
function hasAcceptableSamlMessage({ query, body }) {
  // Core only receives messages in a posted form.
  if (query?.SAMLResponse || query?.SAMLRequest) return false;
  return [body?.SAMLResponse, body?.SAMLRequest].every(
    (message) =>
      !message ||
      (typeof message === "string" &&
        message.length <= MAX_CHARACTERS &&
        isSimpleXml(Buffer.from(message, "base64").toString("utf8"))),
  );
}

module.exports = { hasAcceptableSamlMessage };
