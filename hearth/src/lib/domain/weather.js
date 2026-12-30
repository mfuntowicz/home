import {isRecord} from './contracts.js'
import {addCivilDays, parisDate} from './time.js'

// WMO interpretation for Open-Meteo's daily weather_code (most severe condition).
const conditions = {
  0:'Clear sky', 1:'Mainly clear', 2:'Partly cloudy', 3:'Overcast',
  45:'Fog', 48:'Rime fog',
  51:'Light drizzle', 53:'Drizzle', 55:'Dense drizzle',
  56:'Light freezing drizzle', 57:'Freezing drizzle',
  61:'Light rain', 63:'Rain', 65:'Heavy rain',
  66:'Light freezing rain', 67:'Freezing rain',
  71:'Light snow', 73:'Snow', 75:'Heavy snow', 77:'Snow grains',
  80:'Light showers', 81:'Showers', 82:'Violent showers',
  85:'Snow showers', 86:'Heavy snow showers',
  95:'Thunderstorm', 96:'Thunderstorm with hail', 99:'Thunderstorm with heavy hail'
}

const encoder = new TextEncoder()
const integer = (value,min,max) => Number.isSafeInteger(value) && value >= min && value <= max

export function weatherStatus(weather, now) {
  if (!weather?.updatedAt || now - weather.updatedAt >= 6 * 3600_000) return 'unavailable'
  return now - weather.updatedAt > 90 * 60_000 ? 'stale' : 'fresh'
}

// Weather is a replaceable projection, never part of the ordered device log.
// A malformed replacement must not displace a valid forecast or force a resync.
export function decodeWeather(data, now) {
  if (data.length > 4096 || encoder.encode(data).length > 4096) return null
  let raw
  try {
    raw = JSON.parse(data)
  } catch {
    return null
  }
  if (!isRecord(raw) || Object.keys(raw).length !== 3 || !Array.isArray(raw.days)) return null
  const {city, updated_utc_ms:updatedAt, days} = raw
  if (typeof city !== 'string' || city !== city.trim() || encoder.encode(city).length > 128 ||
      !/\p{L}/u.test(city) || !/^[\p{L} .’'-]+$/u.test(city)) return null
  // Neither permitted string value (city or ISO date) contains ':'. Count field
  // separators too, since JSON.parse would silently discard duplicate fields.
  if (data.split(':').length !== 4 + 6 * days.length) return null
  if (updatedAt === null && days.length === 0) return {city,updatedAt,days}
  if (!integer(updatedAt,1,now + 5 * 60_000) || days.length !== 5) return null
  const first = parisDate(updatedAt)
  const forecast = []
  for (const [i,day] of days.entries()) {
    if (!isRecord(day) || Object.keys(day).length !== 6) return null
    const {date,code,high_c10,low_c10,precipitation_pct,wind_kmh} = day
    if (date !== addCivilDays(first,i) || !Number.isInteger(code) || !Object.hasOwn(conditions,code) ||
        !integer(high_c10,-1000,700) || !integer(low_c10,-1000,high_c10) ||
        !(precipitation_pct === null || integer(precipitation_pct,0,100)) ||
        !(wind_kmh === null || integer(wind_kmh,0,500))) return null
    forecast.push({date,code,condition:conditions[code],highC:high_c10/10,lowC:low_c10/10,
      precipitationChancePct:precipitation_pct,windKmh:wind_kmh})
  }
  return {city,updatedAt,days:forecast}
}
