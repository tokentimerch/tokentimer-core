"use strict";

const { glob: glob14, globSync, hasMagic } = require("glob14");

const KEPT = new Set(["cwd", "ignore", "dot", "nodir", "absolute", "follow", "mark", "realpath", "signal"]);

function optionsFor(options) {
  if (!options || typeof options !== "object" || Array.isArray(options)) return {};
  const kept = {};
  for (const key of KEPT) {
    if (options[key] !== undefined) kept[key] = options[key];
  }
  return kept;
}

function glob(pattern, options, callback) {
  if (typeof options === "function") {
    callback = options;
    options = {};
  }
  const promise = glob14(pattern, optionsFor(options));
  if (typeof callback !== "function") return promise;
  promise.then((matches) => callback(null, matches), (error) => callback(error));
}

glob.sync = (pattern, options) => globSync(pattern, optionsFor(options));
glob.hasMagic = (pattern, options) => hasMagic(pattern, optionsFor(options));
glob.glob = glob14;
glob.globSync = globSync;

module.exports = glob;
