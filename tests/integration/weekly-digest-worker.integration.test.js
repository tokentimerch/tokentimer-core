const { TestUtils, expect } = require("./setup");
const { withFixedClock } = require("../helpers/fixed-clock");

function getWeekStartDateUtc() {
  const now = new Date();
  const day = now.getUTCDay();
  const diff = day === 0 ? 6 : day - 1;
  const monday = new Date(now);
  monday.setUTCDate(now.getUTCDate() - diff);
  monday.setUTCHours(0, 0, 0, 0);
  return monday.toISOString().slice(0, 10);
}

describe("Weekly digest worker integration", function () {
  this.timeout(120000);

  let testUser;
  let workspaceId;
  let contactGroupId;
  let contactId;

  before(async () => {
    testUser = await TestUtils.createVerifiedTestUser();
    const ws = await TestUtils.execQuery(
      "SELECT id FROM workspaces WHERE created_by = $1 LIMIT 1",
      [testUser.id],
    );
    workspaceId = ws.rows[0].id;
    contactGroupId = "digest-main";

    const contact = await TestUtils.execQuery(
      `INSERT INTO workspace_contacts (workspace_id, first_name, last_name, details, created_by)
       VALUES ($1, 'Digest', 'Recipient', $2::jsonb, $3)
       RETURNING id`,
      [workspaceId, JSON.stringify({ email: testUser.email }), testUser.id],
    );
    contactId = contact.rows[0]?.id;
  });

  after(async () => {
    if (workspaceId) {
      await TestUtils.execQuery(
        "DELETE FROM weekly_digest_log WHERE workspace_id = $1",
        [workspaceId],
      );
      await TestUtils.execQuery(
        "DELETE FROM weekly_digest_recipient_log WHERE workspace_id = $1",
        [workspaceId],
      );
      await TestUtils.execQuery("DELETE FROM tokens WHERE workspace_id = $1", [
        workspaceId,
      ]);
    }
  });

  it("checks the selected delivery day and window without resending after a day change", async () => {
    const weekStart = getWeekStartDateUtc();
    const closedMonday = new Date(`${weekStart}T22:45:00Z`);
    closedMonday.setUTCDate(closedMonday.getUTCDate() - 1);
    const openMonday = new Date(closedMonday.getTime() + 15 * 60_000);
    const tuesday = new Date(openMonday);
    tuesday.setUTCDate(tuesday.getUTCDate() + 1);
    const nextTuesday = new Date(tuesday);
    nextTuesday.setUTCDate(nextTuesday.getUTCDate() + 7);
    const nextWeek = new Date(`${weekStart}T00:00:00Z`);
    nextWeek.setUTCDate(nextWeek.getUTCDate() + 7);
    const nextWeekStart = nextWeek.toISOString().slice(0, 10);
    const runDigest = (time) =>
      TestUtils.runNode(
        "node",
        ["src/weekly-digest-runner.js"],
        "apps/worker",
        withFixedClock({ ...process.env, NODE_ENV: "test", TZ: "Australia/Sydney" }, time),
        { captureOutput: true },
      );

    await TestUtils.execQuery(
      `INSERT INTO workspace_settings (
         workspace_id,
         contact_groups,
         default_contact_group_id,
         alert_thresholds,
         delivery_window_start,
         delivery_window_end,
         delivery_window_tz
       )
       VALUES ($1, $2::jsonb, $3, $4::jsonb, '13:00', '13:20', 'Pacific/Honolulu')
       ON CONFLICT (workspace_id) DO UPDATE SET
         contact_groups = EXCLUDED.contact_groups,
         default_contact_group_id = EXCLUDED.default_contact_group_id,
         alert_thresholds = EXCLUDED.alert_thresholds,
         delivery_window_start = EXCLUDED.delivery_window_start,
         delivery_window_end = EXCLUDED.delivery_window_end,
         delivery_window_tz = EXCLUDED.delivery_window_tz`,
      [
        workspaceId,
        JSON.stringify([
          {
            id: contactGroupId,
            name: "Digest Team",
            email_contact_ids: [contactId],
            weekly_digest_email: true,
          },
        ]),
        contactGroupId,
        JSON.stringify([7, 30]),
      ],
    );

    await TestUtils.execQuery(
      `INSERT INTO tokens
        (workspace_id, name, expiration, type, category, contact_group_id)
       VALUES
        ($1, 'digest-soon', CURRENT_DATE + INTERVAL '5 day', 'api_key', 'key_secret', $2),
        ($1, 'digest-later', CURRENT_DATE + INTERVAL '20 day', 'ssl_cert', 'cert', $2),
        ($1, 'digest-ignore', CURRENT_DATE + INTERVAL '120 day', 'other', 'general', $2)`,
      [workspaceId, contactGroupId],
    );
    await TestUtils.execQuery(
      `INSERT INTO token_contact_groups (token_id, workspace_id, contact_group_id)
       SELECT id, workspace_id, $2
         FROM tokens
        WHERE workspace_id = $1
          AND name IN ('digest-soon', 'digest-later', 'digest-ignore')
       ON CONFLICT DO NOTHING`,
      [workspaceId, contactGroupId],
    );

    // 12:45 Sunday in Honolulu is outside the window even though the scheduler is on Monday in Sydney.
    await runDigest(closedMonday.toISOString());
    const outsideWindow = await TestUtils.execQuery(
      "SELECT 1 FROM weekly_digest_recipient_log WHERE workspace_id = $1",
      [workspaceId],
    );
    expect(outsideWindow.rows).to.have.length(0);

    const { stdout } = await runDigest(openMonday.toISOString());
    const firstRun = await TestUtils.execQuery(
      `SELECT tokens_count
       FROM weekly_digest_log
       WHERE workspace_id = $1 AND contact_group_id = $2 AND week_start_date = $3`,
      [workspaceId, contactGroupId, weekStart],
    );
    expect(firstRun.rows).to.have.length(1);
    expect(Number(firstRun.rows[0].tokens_count)).to.be.greaterThan(0);

    const firstClaim = await TestUtils.execQuery(
      `SELECT id, status, channel, tokens_count, recipient_key
       FROM weekly_digest_recipient_log
       WHERE workspace_id = $1 AND week_start_date = $2`,
      [workspaceId, weekStart],
    );
    expect(firstClaim.rows).to.have.length(1);
    const confirmed = stdout.split("\n").find(line => line.includes("Digest delivery confirmed") && line.includes(workspaceId));
    expect(confirmed).to.include('"digestRecipientId":' + JSON.stringify(firstClaim.rows[0].id));
    expect(firstClaim.rows[0].status).to.equal("sent");
    expect(firstClaim.rows[0].channel).to.equal("email");
    expect(Number(firstClaim.rows[0].tokens_count)).to.be.greaterThan(0);
    expect(firstClaim.rows[0].recipient_key).to.match(/^[a-f0-9]{64}$/);
    expect(firstClaim.rows[0].recipient_key).to.not.equal(testUser.email);

    // The runner uses a fixed Node clock, but PostgreSQL timestamps the receipt
    // with wall time. Align the fixture receipt before advancing the test clock.
    const accepted = await TestUtils.execQuery(
      `UPDATE weekly_digest_recipient_log SET provider_accepted_at = $3
       WHERE workspace_id = $1 AND week_start_date = $2
         AND status = 'sent' AND provider_accepted_at IS NOT NULL`,
      [workspaceId, weekStart, openMonday.toISOString()],
    );
    expect(accepted.rowCount).to.equal(1);

    // Skip is the recipient claim row, not weekly_digest_log.
    await runDigest(new Date(openMonday.getTime() + 15 * 60_000).toISOString());

    const secondRun = await TestUtils.execQuery(
      `SELECT COUNT(*)::int AS c
       FROM weekly_digest_log
       WHERE workspace_id = $1 AND contact_group_id = $2 AND week_start_date = $3`,
      [workspaceId, contactGroupId, weekStart],
    );
    expect(secondRun.rows[0].c).to.equal(1);

    const secondClaim = await TestUtils.execQuery(
      `SELECT COUNT(*)::int AS c
       FROM weekly_digest_recipient_log
       WHERE workspace_id = $1 AND week_start_date = $2 AND status = 'sent'`,
      [workspaceId, weekStart],
    );
    expect(secondClaim.rows[0].c).to.equal(1);

    // A Tuesday worker run cannot start a digest while Monday is selected.
    await runDigest(nextTuesday.toISOString());
    const wrongDay = await TestUtils.execQuery(
      `SELECT 1 FROM weekly_digest_recipient_log
       WHERE workspace_id = $1 AND week_start_date = $2`,
      [workspaceId, nextWeekStart],
    );
    expect(wrongDay.rows).to.have.length(0);

    await TestUtils.execQuery(
      "UPDATE workspace_settings SET weekly_digest_day = 2 WHERE workspace_id = $1",
      [workspaceId],
    );
    // A new day in a week already sent must still use the existing receipt.
    await runDigest(tuesday.toISOString());
    await runDigest(nextTuesday.toISOString());
    const tuesdayRepeat = new Date(nextTuesday.getTime() + 15 * 60_000);
    await runDigest(tuesdayRepeat.toISOString());

    const sentWeeks = await TestUtils.execQuery(
      `SELECT week_start_date::text AS week
       FROM weekly_digest_recipient_log
       WHERE workspace_id = $1 AND status = 'sent'
       ORDER BY week_start_date`,
      [workspaceId],
    );
    expect(sentWeeks.rows.map(({ week }) => week)).to.deep.equal([
      weekStart,
      nextWeekStart,
    ]);
    const sends = await TestUtils.execQuery(
      `SELECT COUNT(*)::int AS c FROM audit_events
       WHERE workspace_id = $1 AND action = 'WEEKLY_DIGEST_SENT'`,
      [workspaceId],
    );
    expect(sends.rows[0].c).to.equal(2);
  });
});
