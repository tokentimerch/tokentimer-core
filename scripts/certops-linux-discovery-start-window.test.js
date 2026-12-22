"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const { parseStartLimitInterval, waitForStartWindow } = require("../tests/e2e/helpers/certops-linux-installed-discovery");
test("fixture waits the effective systemd interval after observing active state", async () => {
  const values = {StartLimitIntervalUSec:"10s",StartLimitBurst:"5",ActiveState:"active",ActiveEnterTimestampMonotonic:"100000000"};
  let slept=0;
  await waitForStartWindow({serviceProperty: key=>values[key],checkProcess: async()=>({pid:123,birth:1}),sleep:async ms=>{slept=ms;}});
  assert.equal(slept,10100);
  values.StartLimitIntervalUSec="0"; slept=0;
  await waitForStartWindow({serviceProperty: key=>values[key],checkProcess: async()=>({pid:123,birth:1}),sleep:async ms=>{slept=ms;}});
  assert.equal(slept,0);
  assert.equal(parseStartLimitInterval("500ms"),500);
  assert.throws(()=>parseStartLimitInterval("2min"));
  assert.throws(()=>parseStartLimitInterval("untrusted"));
});
test("fixture refuses a changed service or inactive state", async () => {
  const values = {StartLimitIntervalUSec:"10s",StartLimitBurst:"5",ActiveState:"active",ActiveEnterTimestampMonotonic:"100000000"};
  let count=0;
  await assert.rejects(waitForStartWindow({serviceProperty:key=>values[key],checkProcess:async()=>({pid:++count,birth:1}),now:()=>111000,sleep:async()=>{}}),/identity changed/);
  values.ActiveState="failed";
  await assert.rejects(waitForStartWindow({serviceProperty:key=>values[key],checkProcess:async()=>({pid:1,birth:1}),now:()=>111000,sleep:async()=>{}}),/must be active/);
});
