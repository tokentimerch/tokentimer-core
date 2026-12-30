"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),path=require("node:path");
const root=path.join(__dirname,"..");
test("every planned installed upgrade restart has a bounded active boundary",()=>{
 const parent=fs.readFileSync(path.join(root,"tests/e2e/linux-systemd-real-journey.js"),"utf8");
 const upgrade=fs.readFileSync(path.join(root,"tests/e2e/helpers/linux-systemd-published-upgrade.js"),"utf8");
 const discovery=fs.readFileSync(path.join(root,"tests/e2e/helpers/certops-linux-installed-discovery.js"),"utf8");
 assert.match(parent,/await waitPublishedWindow\(\);\s*command\("systemctl", \["restart", UNIT\]\)/);
 assert.match(parent,/await waitPublishedWindow\(\);\s*process\.kill\(beforeCrash, "SIGKILL"\)/);
 assert.match(upgrade,/await waitPublishedWindow\(\);command\("systemctl",\["stop",unit\]\);assert\.equal\(mainPid\(\),0\);const config/);
 assert.match(upgrade,/await waitPublishedWindow\(\);command\("systemctl",\["stop",unit\]\);assert\.equal\(mainPid\(\),0\);spare/);
 assert.match(upgrade,/await waitPublishedWindow\(\);const seen=await lastSeen\(\),pid=mainPid\(\);command\("systemctl",\["restart",unit\]\)/);
 assert.match(upgrade,/if\(mainPid\(\)>0\)await waitPublishedWindow\(\);command\("systemctl",\["stop",unit\]\)/);
 assert.match(discovery,/await waitForStartWindow\(\{ serviceProperty, checkProcess \}\);\s*await stopAndDrain\(\);/);
 assert.match(discovery,/if \(mainPid\(\) > 0\) await waitForStartWindow\(\{ serviceProperty, checkProcess \}\);/);
});
test("the installed reapplication begins in a fresh systemd start window",()=>{
 const parent=fs.readFileSync(path.join(root,"tests/e2e/linux-systemd-real-journey.js"),"utf8");
 const reapply=fs.readFileSync(path.join(root,"tests/e2e/helpers/linux-systemd-reapply.js"),"utf8");
 assert.match(parent,/const waitStartWindow = \(\) => installedDiscovery\.waitForStartWindow\(/);
 assert.match(parent,/qualifyReapply\(\{[^}]*,waitStartWindow\}\)/);
 assert.match(reapply,/gate\.scenario\(SCENARIOS\[0\],async\(\)=>\{\s*await waitStartWindow\(\);command\("systemctl",\["stop","tokentimer-agent\.service"\]\)/);
});
