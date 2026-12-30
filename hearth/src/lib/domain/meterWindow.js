const WINDOW_MS = 24 * 60 * 60_000
const MAX_GAP_MS = 5 * 60_000
const CLOCK_SKEW_MS = 60_000
const CHANNELS = ['importWh', 'solarWh', 'exportWh']

// The gateway already supplies ordered, immutable readings. Only copy when
// an out-of-order series actually needs sorting.
function ordered(samples) {
  if (!Array.isArray(samples)) return []
  for (let i = 1; i < samples.length; i++) {
    if (samples[i]?.at < samples[i-1]?.at) return samples.toSorted((a, b) => a.at - b.at)
  }
  return samples
}

// Anchor each bar to the moving window, not to local calendar boundaries.
// Only adjacent readings at most five minutes apart yield measured energy.
export function energyWindow(samples, now, minutes = 15) {
  if (!Number.isFinite(now)) throw new TypeError('energyWindow requires a finite now')
  if (minutes !== 15 && minutes !== 60) throw new RangeError('Expected 15 or 60 minute energy bars')
  const bucketMs = minutes * 60_000
  const rows = ordered(samples)
  const latest = rows.findLast(sample => Number.isFinite(sample?.at) && sample.at <= now + CLOCK_SKEW_MS)
  // Keep the 24-hour window aligned to the latest fresh poll. A browser
  // opened between polls must not lose the same few seconds on every reload.
  const end = latest && now - latest.at < CLOCK_SKEW_MS ? latest.at : now
  const start = end - WINDOW_MS

  const totals = {importWh:null, solarWh:null, exportWh:null}
  const intervals = Array.from({length:WINDOW_MS / bucketMs}, (_, i) => ({...totals, at:start + (i+1) * bucketMs}))
  let coverageMs = 0

  let prev
  for (let i = 0; i < rows.length; i++) {
    const curr = rows[i]
    if (!Number.isFinite(curr?.at) || curr.at > end || curr.at < start - MAX_GAP_MS || curr.at === rows[i+1]?.at) continue
    const before = prev
    prev = curr
    if (!before) continue
    const dt = curr.at - before.at
    if (!(dt > 0 && dt <= MAX_GAP_MS)) continue
    const clipStart = Math.max(before.at, start)
    const clipEnd = curr.at
    if (clipEnd <= clipStart) continue

    const first = Math.floor((clipStart - start) / bucketMs)
    const split = Math.min(clipEnd, intervals[first].at)
    let anyMeasured = false
    for (const channel of CHANNELS) {
      const from = before[channel]
      const to = curr[channel]
      if (!Number.isFinite(from) || !Number.isFinite(to) || from < 0 || to < from) continue
      anyMeasured = true
      // The maximum accepted gap is shorter than one interval, so a pair
      // can straddle at most one boundary.
      const delta = to - from
      const part = delta * (split - clipStart) / dt
      intervals[first][channel] = (intervals[first][channel] ?? 0) + part
      if (split < clipEnd) {
        intervals[first + 1][channel] = (intervals[first + 1][channel] ?? 0) + delta * (clipEnd - split) / dt
      }
      totals[channel] = (totals[channel] ?? 0) + delta * (clipEnd - clipStart) / dt
    }
    if (anyMeasured) coverageMs += clipEnd - clipStart
  }

  return {start, end, intervals, totals, coverageMs}
}
