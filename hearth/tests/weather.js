// The last quarter hour before Paris midnight, ahead of the spring DST change.
export const updated = Date.parse('2026-03-28T22:45:00Z')
export const city = 'Saint-Éloi-sur-les-Prés'

export function weatherFixture() {
  const dates = ['2026-03-28','2026-03-29','2026-03-30','2026-03-31','2026-04-01']
  const days = [61,45,73,95,0].map((code,i) => ({
    date:dates[i], code, high_c10:84 + i, low_c10:-17,
    precipitation_pct:i === 1 ? null : 13, wind_kmh:i === 1 ? null : 11
  }))
  return {city, updated_utc_ms:updated, days}
}
