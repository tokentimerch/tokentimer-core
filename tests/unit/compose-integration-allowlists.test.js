"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");

for (const file of ["docker-compose.yml", "docker-compose.dev.yml"]) {
  test(`${file} forwards optional integration host allowlists to the API`, () => {
    const yaml = readFileSync(path.join(__dirname, "../../deploy/compose", file), "utf8");
    const services = yaml.split(/^  api:\r?$/m);
    assert.equal(services.length, 2, "expected one API service");
    const api = services[1].split(/^  [a-z][\w-]*:/m)[0];
    const lines = api.split(/\r?\n/).map((line) => line.trim());
    for (const provider of ["VAULT", "AZURE_VAULT", "GITHUB", "GITLAB"]) {
      const key = `${provider}_ADDRESS_ALLOWLIST`;
      const value = "${" + key + ":-}";
      assert.ok(lines.includes(`${key}: ${value}`) || lines.includes(`- ${key}=${value}`), key);
    }
  });
}
