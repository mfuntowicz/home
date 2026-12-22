import {clockAt, forecastDays} from '../../house.js'

const paris = {timeZone: 'Europe/Paris'}
const hourFormatter = new Intl.DateTimeFormat('en-GB', {...paris, hour: '2-digit', minute: '2-digit', hourCycle: 'h23'})
const dateFormatter = new Intl.DateTimeFormat('en-CA', {...paris, year: 'numeric', month: '2-digit', day: '2-digit'})

export {clockAt, forecastDays}

export function parisHour(instant) {
  return hourFormatter.format(new Date(instant))
}

export function parisDate(instant) {
  const parts = Object.fromEntries(dateFormatter.formatToParts(new Date(instant)).map(part => [part.type, part.value]))
  return `${parts.year}-${parts.month}-${parts.day}`
}

export function addCivilDays(date, days) {
  const [year, month, day] = date.split('-').map(Number)
  return new Date(Date.UTC(year, month - 1, day + days, 12)).toISOString().slice(0, 10)
}

export function readingAge(observedAt, now = Date.now()) {
  const ageMs = Math.max(0, now - Date.parse(observedAt))
  if (ageMs < 60_000) return 'just now'
  const minutes = Math.floor(ageMs / 60_000)
  if (minutes < 60) return minutes + ' min ago'
  const hours = Math.floor(minutes / 60)
  return hours + ' h ago'
}
