function selectLatestFeed(candidates, minimumTime = 0) {
  let latest = null;
  let latestTime = minimumTime;
  for (const feed of candidates) {
    if (!feed || (!Array.isArray(feed.stories) && !Array.isArray(feed.cards))) continue;
    if (["stories", "cards"].some(k => k in feed && (!Array.isArray(feed[k]) ||
        feed[k].some(row => !row || typeof row.id !== "string")))) continue;
    const time = Date.parse(feed.scan_completed_at || feed.generated_at);
    if (!Number.isFinite(time) || time < latestTime || (latest && time === latestTime)) continue;
    latest = feed;
    latestTime = time;
  }
  return latest;
}

if (typeof module !== "undefined") module.exports = { selectLatestFeed };
