// Counters are whole Wh. Clipping a measured interval at a bar or window
// boundary can leave a fraction of a Wh; never label it as measured zero.
export function energyLabel(wh, exported = false, unit = wh >= 1000 ? 'kWh' : 'Wh') {
  if (wh == null) return '—'
  const sign = exported && wh > 0 ? '−' : ''
  if (unit === 'kWh') return `${sign}${Math.round(wh) / 1000} kWh`
  const value = wh < 0.1 ? Number(wh.toPrecision(1)) : Math.round(wh * 10) / 10
  return `${sign}${value} Wh`
}

export function measuredDuration(ms) {
  if (ms < 1000) return '<1 s'
  if (ms < 60_000) return `${Math.floor(ms / 1000)} s`
  const minutes = Math.floor(ms / 60_000)
  if (minutes < 60) return `${minutes} min`
  const hours = Math.floor(minutes / 60)
  return minutes % 60 ? `${hours} h ${minutes % 60} min` : `${hours} h`
}
