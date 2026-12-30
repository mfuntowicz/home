const MINUTE = 60_000
const DAY_MINUTES = 24 * 60

// A DNS observation is the count in one UTC minute, not a cumulative meter.
// Include the running minute exactly once, without rounding it to a full bar.
export function dnsStart(now) {
  return (Math.floor(now / MINUTE) - DAY_MINUTES + 1) * MINUTE
}

export function dnsWindow(rows, now, minutes) {
  if (minutes !== 15 && minutes !== 60) throw new RangeError('Expected 15 or 60 minute DNS bars')
  const start = dnsStart(now)
  const end = start + DAY_MINUTES * MINUTE
  const duration = minutes * MINUTE
  const intervals = Array.from({length:DAY_MINUTES / minutes}, (_,i) => ({
    start:start+i*duration, coverage:0, queries:null, served:null, blocked:null
  }))
  const totals = {queries:0, served:0, blocked:0}
  let coverage = 0, latest = null
  for (const [at, queries, served, blocked] of rows) {
    if (at < start || at >= end) continue
    const bar = intervals[Math.floor((at-start) / duration)]
    bar.queries = (bar.queries ?? 0) + queries
    bar.served = (bar.served ?? 0) + served
    bar.blocked = (bar.blocked ?? 0) + blocked
    bar.coverage++
    totals.queries += queries
    totals.served += served
    totals.blocked += blocked
    coverage++
    latest = at
  }
  // Allow for a running minute and one late poll before marking the feed stale.
  const stale = latest === null ? rows.length > 0 : now - latest >= 3 * MINUTE
  return {start, end, intervals, coverage, latest, stale, totals:coverage ? totals : null}
}
