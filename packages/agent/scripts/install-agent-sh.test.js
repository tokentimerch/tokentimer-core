"use strict";

// Dry-run coverage for install-agent.sh. The installer is POSIX shell and
// only starts on Linux/macOS, so these skip elsewhere.

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const os = require("node:os");
const { spawnSync } = require("node:child_process");

const installer = path.join(__dirname, "install-agent.sh");
const supported = process.platform === "linux" || process.platform === "darwin";

function runInstaller(args, env = {}) {
  const result = spawnSync("sh", [installer, "--dry-run", ...args], {
    encoding: "utf8",
    timeout: 15_000,
    env: { ...process.env, TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: "", ...env },
  });
  assert.ifError(result.error);
  return result;
}

function dryRun(extraArgs, env = {}) {
  return runInstaller(
    ["--api-url", "https://cp.example.com", "--workspace-id", "ws-1", "--no-trust-store", ...extraArgs],
    env,
  );
}

describe(
  "install-agent.sh polkit grants on re-run",
  // skip-reason: platform - install-agent.sh is POSIX shell and only runs on Linux/macOS
  { skip: !supported },
  () => {
    it("refuses the legacy backend before claiming a reload rule was installed", () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-polkit-check-"));
      try {
        fs.writeFileSync(path.join(dir, "pkaction"), '#!/bin/sh\nprintf "pkaction version 0.105\\n"\n', { mode: 0o755 });
        const result = dryRun(["--reload-service", "nginx"], { PATH: `${dir}${path.delimiter}${process.env.PATH}` });
        assert.notEqual(result.status, 0);
        assert.match(result.stderr, /polkit JavaScript rules/);
        assert.doesNotMatch(result.stdout, /Installing agent package/);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });
    it("merges --reload-service with the rule already on the host by default", () => {
      const result = dryRun(["--reload-service", "nginx"]);
      assert.equal(result.status, 0, result.stderr);
      assert.match(
        result.stdout,
        /polkit --user tokentimer-agent --rule-file \S+ --reload-service nginx/,
      );
      assert.doesNotMatch(result.stdout, /--replace/);
    });

    it("only replaces when --replace-reload-services is passed", () => {
      const result = dryRun([
        "--replace-reload-services",
        "--reload-service",
        "haproxy",
      ]);
      assert.equal(result.status, 0, result.stderr);
      assert.match(
        result.stdout,
        /polkit --user tokentimer-agent --rule-file \S+ --replace --reload-service haproxy/,
      );
    });

    it("leaves an existing rule alone when no reload flags are given", () => {
      const result = dryRun([]);
      assert.equal(result.status, 0, result.stderr);
      assert.match(
        result.stdout,
        /no --reload-service set; leaving \S+ untouched/,
      );
    });

    it("removes the rule only on an explicit replace with no services", () => {
      const result = dryRun(["--replace-reload-services"]);
      assert.equal(result.status, 0, result.stderr);
      assert.match(
        result.stdout,
        /polkit --user tokentimer-agent --rule-file \S+ --replace$/m,
      );
    });
  },
);

const installRoot = "/opt/tokentimer-agent";
const unitPath = "/etc/systemd/system/tokentimer-agent.service";
const dropInPath = `${unitPath}.d/override.conf`;
const memoryDropInPath = `${unitPath}.d/memory.conf`;
const polkitPath = "/etc/polkit-1/rules.d/50-tokentimer-agent.rules";

function fileSnapshot(filename) {
  try {
    const stat = fs.lstatSync(filename, { throwIfNoEntry: false });
    return stat ? [stat.ino, stat.mode, stat.size, stat.mtimeMs, stat.ctimeMs] : null;
  } catch (error) {
    // A dry run under the maintainer's unprivileged account cannot modify
    // entries it cannot traverse. Also snapshot the policy directory itself.
    if (error.code === "EACCES") return "inaccessible";
    throw error;
  }
}

function linuxHostSnapshot(writePath) {
  const user = spawnSync("getent", ["passwd", "tokentimer-agent"], { encoding: "utf8" });
  assert.ifError(user.error);
  assert.ok([0, 2].includes(user.status), user.stderr);
  const paths = [
    installRoot, `${installRoot}/app`, `${installRoot}/state`,
    `${installRoot}/state/config.json`, `${installRoot}/state/bootstrap.env`,
    unitPath, `${unitPath}.d`, dropInPath, memoryDropInPath, path.dirname(polkitPath), polkitPath, writePath,
  ];
  return {
    user: user.stdout,
    files: Object.fromEntries(paths.map(filename => [filename, fileSnapshot(filename)])),
  };
}

describe(
  "install-agent.sh Linux systemd dry runs",
  // skip-reason: platform - validates Linux systemd paths and system account state
  { skip: process.platform !== "linux" },
  () => {
    it("previews installation and removal without changing files or the service account", t => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-agent-dry-run-"));
      t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
      const writePath = path.join(dir, "certificates");
      const unexpectedSystemctl = path.join(dir, "unexpected-systemctl");
      fs.writeFileSync(
        path.join(dir, "systemctl"),
        "#!/bin/sh\n[ \"$1\" = list-unit-files ] && exit 0\nprintf '%s\\n' \"$*\" >> \"$UNEXPECTED_SYSTEMCTL\"\nexit 1\n",
        { mode: 0o755 },
      );
      const env = {
        PATH: `${dir}${path.delimiter}${process.env.PATH}`,
        UNEXPECTED_SYSTEMCTL: unexpectedSystemctl,
      };
      const before = linuxHostSnapshot(writePath);

      const install = dryRun(["--write-path", writePath], env);
      assert.equal(install.status, 0, install.stderr);
      assert.ok(install.stdout.includes(`[dry-run] mkdir -p ${installRoot}/state`));
      assert.ok(install.stdout.includes(
        `[dry-run] write ${installRoot}/state/config.json (0600) with serverUrl=https://cp.example.com workspaceId=ws-1`,
      ));
      assert.ok(install.stdout.includes(`[dry-run] mkdir -p ${writePath}`));
      assert.ok(install.stdout.includes(`[dry-run]   ReadWritePaths=${installRoot}/state ${writePath}`));
      assert.ok(install.stdout.includes(`[dry-run] write ${dropInPath} from:`));
      assert.match(install.stdout, /\[dry-run\] systemctl restart tokentimer-agent\.service/);
      assert.deepEqual(linuxHostSnapshot(writePath), before);

      const uninstall = runInstaller(["--uninstall"], env);
      assert.equal(uninstall.status, 0, uninstall.stderr);
      assert.match(uninstall.stdout, /\[dry-run\] systemctl stop tokentimer-agent\.service/);
      assert.match(uninstall.stdout, /\[dry-run\] systemctl disable tokentimer-agent\.service/);
      assert.ok(uninstall.stdout.includes(`[dry-run] rm -f ${unitPath}`));
      assert.ok(uninstall.stdout.includes(`[dry-run] rm -f ${dropInPath} ${memoryDropInPath}`));
      assert.ok(uninstall.stdout.includes(`[dry-run] rm -f ${polkitPath}`));
      assert.ok(uninstall.stdout.includes(`[dry-run] rm -rf ${installRoot}/app`));
      assert.ok(uninstall.stdout.includes(`  - ${installRoot}/state (agent credential, keys, replay store)`));
      assert.doesNotMatch(uninstall.stdout, /\[dry-run\] (?:userdel|deluser)\b/);
      assert.deepEqual(linuxHostSnapshot(writePath), before);
      assert.equal(fs.existsSync(unexpectedSystemctl), false);
    });

    it("keeps the operator's memory limit unless --memory-max is given", () => {
      const upgrade = dryRun([]);
      assert.equal(upgrade.status, 0, upgrade.stderr);
      assert.doesNotMatch(upgrade.stdout, /\[dry-run\] (write|rm).*memory\.conf/);

      for (const args of [["--memory-max", "768M"], ["--memory-max=768M"]]) {
        const raised = dryRun(args);
        assert.equal(raised.status, 0, raised.stderr);
        assert.ok(raised.stdout.includes(`[dry-run] write ${memoryDropInPath} from:`));
        assert.match(raised.stdout, /^\[dry-run\] {3}MemoryMax=768M$/m);
      }

      const packaged = dryRun(["--memory-max", "default"]);
      assert.equal(packaged.status, 0, packaged.stderr);
      assert.ok(packaged.stdout.includes(`[dry-run] rm -f ${memoryDropInPath}`));

      for (const [size, reason] of [["768", /must look like 768M/], ["1M", /must be at least 128M/]]) {
        const invalid = dryRun(["--memory-max", size]);
        assert.equal(invalid.status, 1, invalid.stdout);
        assert.match(invalid.stderr, reason);
        assert.ok(invalid.stderr.includes(`invalid --memory-max: ${size}\n`), invalid.stderr);
        assert.doesNotMatch(invalid.stdout, /\[dry-run\] (?:mkdir|write|systemctl)\b/);
      }
    });

    it("fails closed on missing and invalid required arguments", () => {
      for (const [args, message] of [
        [["--workspace-id", "ws-1"], /--api-url is required/],
        [["--api-url", "https://cp.example.com"], /--workspace-id is required/],
        [["--api-url", "http://cp.example.com", "--workspace-id", "ws-1"], /--api-url was rejected/],
      ]) {
        const result = runInstaller(args);
        assert.equal(result.status, 1, result.stdout);
        assert.match(result.stderr, message);
        assert.doesNotMatch(result.stdout, /\[dry-run\] (?:mkdir|write|systemctl)\b/);
      }
    });

    it("rejects invalid webroots before splitting arguments or changing the installation", t => {
      const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "tt-webroot-path-")));
      t.after(() => fs.rmSync(root, { recursive: true, force: true }));
      for (const name of ["two sites", "a,b", "~site", "(site)", "site#1", "café"]) {
        const directory = path.join(root, name);
        fs.mkdirSync(directory);
        for (const args of [["--acme-webroot", directory], [`--acme-webroot=${directory}`]]) {
          const result = dryRun(args);
          assert.equal(result.status, 1, result.stdout);
          assert.match(result.stderr, /invalid --acme-webroot/);
          assert.doesNotMatch(result.stdout, /\[dry-run\]/);
        }
      }
    });

    it("grants a webroot's challenge directory only, and keeps its owner", t => {
      const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "tt-agent-webroot-")));
      t.after(() => fs.rmSync(root, { recursive: true, force: true }));
      const webroot = path.join(root, "html");
      const challengeDir = path.join(webroot, ".well-known", "acme-challenge");
      fs.mkdirSync(webroot);

      const fresh = dryRun(["--acme-webroot", webroot]);
      assert.equal(fresh.status, 0, fresh.stderr);
      assert.ok(fresh.stdout.includes(`[dry-run]   ReadWritePaths=${installRoot}/state -${challengeDir}`));
      assert.ok(fresh.stdout.includes(`[dry-run] mkdir ${challengeDir}`));
      const commands = fresh.stdout.split("\n").filter(line => line.startsWith("[dry-run] ch") || line.startsWith("[dry-run] setfacl"));
      assert.ok(commands.some(line => line.endsWith(challengeDir)));
      assert.ok(!commands.some(line => line.includes("chown") && line.includes(webroot)));
      assert.ok(!commands.some(line => line.endsWith(` ${webroot}`)));
      assert.deepEqual(fs.readdirSync(webroot), []);

      fs.mkdirSync(challengeDir, { recursive: true });
      const existing = dryRun([`--acme-webroot=${webroot}`]);
      assert.equal(existing.status, 0, existing.stderr);
      assert.doesNotMatch(existing.stdout, /\[dry-run\] (?:mkdir|chmod 0755) \S*\.well-known/);
    });

    it("asks for setfacl before changing the group of a private challenge directory", t => {
      const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "tt-agent-webroot-")));
      t.after(() => fs.rmSync(root, { recursive: true, force: true }));
      const challengeDir = path.join(root, "html", ".well-known", "acme-challenge");
      fs.mkdirSync(challengeDir, { recursive: true });
      // Every command of this host except setfacl.
      const tools = path.join(root, "tools");
      fs.mkdirSync(tools);
      const seen = new Set(["setfacl"]);
      for (const directory of process.env.PATH.split(path.delimiter)) {
        if (!path.isAbsolute(directory) || !fs.existsSync(directory)) continue;
        for (const name of fs.readdirSync(directory)) {
          if (seen.has(name)) continue;
          seen.add(name);
          fs.symlinkSync(path.join(directory, name), path.join(tools, name));
        }
      }
      const install = () => dryRun(["--acme-webroot", path.join(root, "html")], { PATH: tools });

      fs.chmodSync(challengeDir, 0o750);
      const refused = install();
      assert.equal(refused.status, 1, refused.stdout);
      assert.match(refused.stderr, /Install the acl package/);
      assert.doesNotMatch(refused.stdout, /\[dry-run\] ch(?:grp|mod) .*acme-challenge/);

      fs.chmodSync(challengeDir, 0o755);
      const shared = install();
      assert.equal(shared.status, 0, shared.stderr);
      assert.ok(shared.stdout.includes(`[dry-run] chgrp tokentimer-agent ${challengeDir}`), shared.stdout);
    });

    it("lists the folders of an earlier installation that a re-run removes", t => {
      const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "tt-agent-rerun-")));
      t.after(() => fs.rmSync(root, { recursive: true, force: true }));
      // The same package, with its drop-in in a directory this test can write.
      const agent = path.join(root, "agent");
      const link = (from, to, except) => {
        fs.mkdirSync(to, { recursive: true });
        for (const name of fs.readdirSync(from)) {
          if (name !== except) fs.symlinkSync(path.join(from, name), path.join(to, name));
        }
      };
      link(path.join(__dirname, ".."), agent, "scripts");
      link(__dirname, path.join(agent, "scripts"), "install-agent.sh");
      const dropIns = path.join(root, "drop-ins");
      const source = fs.readFileSync(installer, "utf8");
      const script = source.replace(/^UNIT_DROPIN_DIR=.*$/m, () => `UNIT_DROPIN_DIR="${dropIns}"`);
      assert.notEqual(script, source);
      const copy = path.join(agent, "scripts", "install-agent.sh");
      fs.writeFileSync(copy, script);
      const webroot = path.join(root, "html");
      fs.mkdirSync(webroot);
      const rerun = options => {
        const result = spawnSync("sh", [copy, "--dry-run", "--api-url", "https://cp.example.com", "--workspace-id", "ws-1", "--no-trust-store", ...options], {
          encoding: "utf8", timeout: 15_000, env: { ...process.env, TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: "" },
        });
        assert.equal(result.status, 0, result.stderr);
        return result.stdout;
      };

      assert.doesNotMatch(rerun(["--write-path", "/srv/tls"]), /WARNING/);
      fs.mkdirSync(dropIns);
      fs.writeFileSync(
        path.join(dropIns, "override.conf"),
        `[Service]\nReadWritePaths=${installRoot}/state /srv/tls -${webroot}/.well-known/acme-challenge\n`,
      );
      const upgraded = rerun([]);
      assert.match(upgraded, /WARNING: the agent loses access to folders/);
      assert.match(upgraded, /^install-agent: {8}--write-path \/srv\/tls$/m);
      assert.ok(upgraded.includes(`       --acme-webroot ${webroot}\n`));
      const partial = rerun(["--acme-webroot", webroot]);
      assert.match(partial, /^install-agent: {8}--write-path \/srv\/tls$/m);
      assert.doesNotMatch(partial, /^install-agent: +--acme-webroot/m);
      assert.doesNotMatch(rerun(["--write-path", "/srv/tls", "--acme-webroot", webroot]), /WARNING/);
    });

    it("refuses a missing, relative or redirected webroot before installing", t => {
      const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "tt-agent-webroot-")));
      t.after(() => fs.rmSync(root, { recursive: true, force: true }));
      const webroot = path.join(root, "html");
      fs.mkdirSync(webroot);
      fs.symlinkSync(webroot, path.join(root, "current"));
      const redirected = path.join(root, "redirected");
      fs.mkdirSync(redirected);
      fs.symlinkSync(root, path.join(redirected, ".well-known"));
      for (const [candidate, message] of [
        [path.join(root, "missing"), /not an existing directory/],
        ["html", /invalid --acme-webroot/],
        [path.join(root, "current"), new RegExp(`symbolic link; pass the real path ${webroot}`)],
        [redirected, /\.well-known is a symbolic link/],
      ]) {
        const result = dryRun(["--acme-webroot", candidate]);
        assert.equal(result.status, 1, result.stdout);
        assert.match(result.stderr, message);
        assert.doesNotMatch(result.stdout, /\[dry-run\]/);
      }
    });

    it("prepares the service group on a fresh install and after an interrupted install", t => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-agent-group-"));
      t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
      const commands = {
        id: '[ "$1" = tokentimer-agent ] || exec /usr/bin/id "$@"\n[ "$TT_EXISTING_USER" = 1 ]',
        getent: '[ "$1" = group ] && [ "$2" = tokentimer-agent ] && [ "$TT_EXISTING_GROUP" = 1 ]',
        groupadd: "exit 90",
        useradd: "exit 90",
      };
      for (const [name, command] of Object.entries(commands)) {
        fs.writeFileSync(path.join(dir, name), `#!/bin/sh\n${command}\n`, { mode: 0o755 });
      }
      const env = { PATH: `${dir}${path.delimiter}${process.env.PATH}` };
      const groupCreate = "[dry-run] groupadd --system tokentimer-agent";
      const fresh = dryRun([], env);
      assert.equal(fresh.status, 0, fresh.stderr);
      assert.match(fresh.stdout, /\[dry-run\] groupadd --system tokentimer-agent\r?\n\[dry-run\] useradd --system --gid tokentimer-agent /);

      const retry = dryRun([], { ...env, TT_EXISTING_USER: "1" });
      assert.equal(retry.status, 0, retry.stderr);
      assert.ok(retry.stdout.includes(groupCreate));
      assert.doesNotMatch(retry.stdout, /\[dry-run\] user(?:add|mod)\b/);

      const reinstall = dryRun([], { ...env, TT_EXISTING_USER: "1", TT_EXISTING_GROUP: "1" });
      assert.equal(reinstall.status, 0, reinstall.stderr);
      assert.doesNotMatch(reinstall.stdout, /\[dry-run\] (?:groupadd|useradd|usermod)\b/);
    });
  },
);

describe(
  "packaged service memory limit",
  // skip-reason: platform - the stop explanation reads Linux cgroup files
  { skip: process.platform !== "linux" },
  () => {
    const explain = (exitStatus) => {
      const result = spawnSync("sh", [path.join(__dirname, "../bin/explain-memory-stop.sh")], {
        encoding: "utf8",
        timeout: 15_000,
        env: { PATH: process.env.PATH, ...(exitStatus ? { EXIT_STATUS: exitStatus } : {}) },
      });
      assert.ifError(result.error);
      assert.equal(result.status, 0, result.stderr);
      return result.stdout;
    };

    it("reports an existing memory drop-in without printing arbitrary file contents", (t) => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-memory-keep-"));
      t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
      const dropIn = path.join(dir, "memory.conf");
      const script = fs.readFileSync(installer, "utf8")
        .replace('MEMORY_DROPIN_FILE="$UNIT_DROPIN_DIR/memory.conf"', 'MEMORY_DROPIN_FILE="$TEST_MEMORY_DROPIN"');
      for (const value of ["640M", "1G", "infinity", "unexpected text"]) {
        fs.writeFileSync(dropIn, `[Service]\nMemoryMax=${value}\n`);
        const result = spawnSync("sh", ["-c", script, installer, "--dry-run", "--api-url", "https://cp.example.com",
          "--workspace-id", "ws-1", "--no-trust-store"], {
          encoding: "utf8", timeout: 15_000, env: { ...process.env, TEST_MEMORY_DROPIN: dropIn, TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: "" },
        });
        assert.equal(result.status, 0, result.stderr);
        const expected = value === "unexpected text" ? "see memory.conf" : value;
        assert.ok(result.stdout.includes(`Keeping existing memory limit (${expected})`));
        assert.doesNotMatch(result.stdout, /unexpected text/);
      }
    });

    it("bounds the service and names an existing stop script", () => {
      const unit = fs.readFileSync(path.join(__dirname, "tokentimer-agent.service"), "utf8");
      for (const setting of ["MemoryMax=512M", "MemorySwapMax=0", "OOMPolicy=continue"]) {
        assert.match(unit, new RegExp(`^${setting}$`, "m"));
      }
      const script = /^ExecStopPost=-\/bin\/sh \/opt\/tokentimer-agent\/app\/(\S+)$/m.exec(unit)[1];
      assert.ok(fs.existsSync(path.join(__dirname, "..", script)));
    });

    it("explains a full heap and stays silent on ordinary stops", () => {
      assert.match(explain("ABRT"), /heap was full/);
      for (const status of ["", "0", "1", "86", "TERM"]) assert.equal(explain(status), "");
    });

    it("reports cgroup evidence without attributing an earlier child kill to the agent", () => {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), "tt-memory-stop-"));
      const source = fs.readFileSync(path.join(__dirname, "../bin/explain-memory-stop.sh"), "utf8");
      const limit = 512 * 1024 * 1024;
      const v2 = { "memory.max": limit };
      const v1 = { "memory.limit_in_bytes": limit };
      const cases = [
        // A child killed before a manual SIGKILL leaves the same counters as a direct kill.
        ["v2 earlier child", "", { ...v2, "memory.events": "oom 1\noom_kill 1\n" }, /service reached its memory limit \(512 MiB\).*earlier kill/],
        ["v2 earlier child then host", "", { ...v2, "memory.events": "oom 1\noom_kill 2\n" }, /host or a parent cgroup/],
        ["v2 heap", "", v2, /heap was full .*with your original options and --memory-max SIZE/, "ABRT"],
        ["v2 unlimited", "", { "memory.max": "max" }, /heap was full .*memory limit: unlimited/, "ABRT"],
        ["v1 unlimited", "memory", { "memory.limit_in_bytes": "9223372036854771712" }, /heap was full .*memory limit: unlimited/, "ABRT"],
        ["v2 host", "", { ...v2, "memory.events": "oom 0\noom_kill 1\n" }, /host or a parent cgroup/],
        ["v2 manual kill", "", { ...v2, "memory.events": "oom 0\noom_kill 0\n" }, /^$/],
        // A refused request of several pages leaves the recorded peak just below the limit.
        ["v1 limit", "memory", { ...v1, "memory.failcnt": 3, "memory.max_usage_in_bytes": limit - 4096, "memory.oom_control": "under_oom 0\noom_kill 1\n" }, /service reached its memory limit \(512 MiB\)/],
        ["v1 host", "memory", { ...v1, "memory.failcnt": 0, "memory.max_usage_in_bytes": limit / 2, "memory.oom_control": "under_oom 0\noom_kill 1\n" }, /host or a parent cgroup/],
        ["v1 manual kill", "memory", { ...v1, "memory.failcnt": 3, "memory.max_usage_in_bytes": limit, "memory.oom_control": "under_oom 0\noom_kill 0\n" }, /^$/],
      ];
      try {
        for (const [name, controller, files, expected, status = "KILL"] of cases) {
          const host = path.join(root, name.replaceAll(" ", "-"));
          const cgroup = path.join(host, "cgroup", controller, "agent.service");
          fs.mkdirSync(cgroup, { recursive: true });
          for (const [file, value] of Object.entries(files)) fs.writeFileSync(path.join(cgroup, file), `${value}\n`);
          fs.writeFileSync(path.join(host, "self"), `${controller ? "9:memory:/agent.service\n1:name=systemd:/agent.service\n" : ""}0::/agent.service\n`);
          const script = source.replaceAll("/sys/fs/cgroup", `${host}/cgroup`).replaceAll("/proc/self/cgroup", `${host}/self`);
          const result = spawnSync("sh", ["-c", script], {
            encoding: "utf8", timeout: 15_000, env: { PATH: process.env.PATH, EXIT_STATUS: status },
          });
          assert.equal(result.status, 0, `${name}: ${result.stderr}`);
          assert.equal(result.stderr, "", name);
          assert.match(result.stdout, expected, name);
          if (status === "KILL" || name.includes("unlimited")) {
            assert.doesNotMatch(result.stdout, /killed it|raise the limit|--memory-max/, name);
          }
        }
      } finally {
        fs.rmSync(root, { recursive: true, force: true });
      }
    });
  },
);
