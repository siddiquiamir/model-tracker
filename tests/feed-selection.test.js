const { test } = require("node:test");
const assert = require("node:assert/strict");
const { selectLatestFeed } = require("../docs/feed-selection.js");

test("a newer empty snapshot beats populated stale data, including on slow refreshes", () => {
  const old = { stories: [{ id: "withdrawn" }], generated_at: "2026-12-10T00:00:00Z" };
  const empty = { cards: [], scan_completed_at: "2026-12-11T00:00:00Z" };
  const broken = { stories: [null], generated_at: "2026-12-12T00:00:00Z" };
  assert.equal(selectLatestFeed([old, broken, empty]), empty);
  assert.equal(selectLatestFeed([old], Date.parse(empty.scan_completed_at)), null);
  assert.equal(selectLatestFeed([old, { stories: [], generated_at: "invalid" }]), old);
});
