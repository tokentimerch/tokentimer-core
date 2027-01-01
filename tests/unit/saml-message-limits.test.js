"use strict";

const { it } = require("node:test");
const assert = require("node:assert/strict");
const { hasAcceptableSamlMessage } = require("../../apps/api/sso/saml-message-limits.js");

const accepts = (xml, field = "SAMLResponse") =>
  hasAcceptableSamlMessage({ body: { [field]: Buffer.from(xml).toString("base64") } });
const list = (count, item) => Array.from({ length: count }, (_, index) => item(index)).join("");
const type = `xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string"`;

it("accepts what identity providers send", () => {
  for (const xml of [
    `<?xml version="1.0" encoding="UTF-8"?>\r\n<samlp:Response ID='_1' Destination="https://sp.example.test/?a=1&amp;b=2">\r\n</samlp:Response>\r\n`,
    `<Response><!-- a < b & c --><Value ><![CDATA[<R&D>]]></Value ><Empty\n a = "1>0" /></Response>`,
    `<Response><Value>Caf\u00e9 &lt;R&amp;D&gt; &#233;&#xE9;</Value></Response>`,
    // A thousand groups, as one list and as one attribute each.
    `<Response>${list(1_000, (n) => `<saml:Value ${type}>R&amp;D &lt;${n}&gt;</saml:Value>`)}</Response>`,
    `<Response>${list(1_000, (n) => `\n<Attribute Name="groups" NameFormat="basic"><Value ${type}>Team ${n}</Value></Attribute>`)}</Response>`,
  ]) {
    assert.equal(accepts(xml), true, xml.slice(0, 80));
    assert.equal(accepts(xml, "SAMLRequest"), true, xml.slice(0, 80));
  }
  for (const request of [{}, { query: {}, body: {} }, { query: { next: "/" }, body: { SAMLResponse: "" } }]) {
    assert.equal(hasAcceptableSamlMessage(request), true);
  }
});

it("refuses a message that is not one complete element", () => {
  for (const xml of [
    " ", "text", "<a>", "</a>", "<a></b>", "<a><b></a></b>", "<a/><a/>", "<a", "<a b>", "<a b=1/>", `<a b="1"c="2"/>`,
    `<a b="<"/>`, `<a b="&c;"/>`, "<a>&c;</a>", "<a>&</a>", "<1/>", "<a:b:c/>", `<a\u00a0b=""/>`, "<a></a\u00a0>", "<a><!-- </a>", "<a><![CDATA[</a>", "<a><?b></a>",
    "<!DOCTYPE a><a/>",
  ]) {
    assert.equal(accepts(xml), false, xml);
  }
});

it("refuses a message far larger than a sign-in answer", () => {
  for (const content of [
    "x".repeat(1_000_000),
    list(3_000, () => "<a/>"),
    list(3_000, () => "<!---->"),
    list(200, (n) => `<a${n}/>`),
    `<a ${list(11_000, (n) => ` a${n}=""`)}/>`,
    "<a>".repeat(60) + "</a>".repeat(60),
  ]) {
    assert.equal(accepts(`<Response>${content}</Response>`), false, content.slice(0, 20));
  }
});
