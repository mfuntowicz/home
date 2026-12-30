<script>
  import {
    CloudSun, CloudRain, Cloud, Sun, CloudDrizzle, CloudFog, CloudSnow,
    CloudLightning, CloudHail, Droplets, Wind
  } from '@lucide/svelte'
  import DayDetail from './DayDetail.svelte'
  import {addCivilDays} from '../domain/time.js'

  let {
    days = [],
    today,
    selectedDate = '',
    onChoose,
    detailsOpen = false,
    onShowDetails,
    onCloseDetails,
    live = false,
    stale = false,
    updatedAt = null
  } = $props()

  const weekday = new Intl.DateTimeFormat('en-GB',{timeZone:'UTC',weekday:'short'})
  const slots = $derived(Array.from({length:5}, (_,i) => {
    const date = addCivilDays(today,i)
    const day = days.find(item => item.date === date)
    const label = i === 0 ? 'Today' : weekday.format(new Date(date + 'T12:00:00Z'))
    return {date,label,day}
  }))
  const selected = $derived(slots.find(slot => slot.day && slot.date === selectedDate) ?? slots.find(slot => slot.day))
  const selectedDay = $derived(selected?.day)
  const metric = (value,unit) => value == null ? '—' : value + unit
  const icons = {
    'Partly cloudy': CloudSun,
    'Showers': CloudRain,
    'Cloudy': Cloud,
    'Sunny': Sun,
    'Drizzle': CloudDrizzle
  }
  function iconFor(day) {
    const {code,condition} = day
    if (code === undefined) return Object.hasOwn(icons,condition) ? icons[condition] : Cloud
    if (code <= 1) return Sun
    if (code === 2) return CloudSun
    if (code === 3) return Cloud
    if (code <= 48) return CloudFog
    if (code <= 57) return CloudDrizzle
    if (code <= 67 || (code >= 80 && code <= 82)) return CloudRain
    if (code <= 86) return CloudSnow
    return code === 95 ? CloudLightning : CloudHail
  }

  function choose(day) {
    if (day.date === selectedDay?.date && day.date === selectedDate) onShowDetails?.(day.date)
    else onChoose?.(day.date)
  }
</script>

<div class="forecast">
  <div class="row">
    <h2>Forecast</h2>
    <small>
      {#if live}
        {#if updatedAt}<a href="https://open-meteo.com/" rel="noreferrer" target="_blank">Open-Meteo</a>{' · '}{/if}°C
      {:else}
        Demo · °C
      {/if}
    </small>
  </div>
  <div class="daystrip" role="group" aria-label="Five-day forecast">
    {#each slots as slot (slot.date)}
      {@const day = slot.day}
      {#if day}
        {@const Icon = iconFor(day)}
        <button
          class={{sunny:Icon === Sun}}
          data-date={day.date}
          aria-pressed={day.date === selectedDay?.date}
          aria-expanded={day.date === selectedDay?.date && detailsOpen}
          onclick={() => choose(day)}
          aria-label={day.date + ' · ' + day.condition + ' · High ' + metric(day.highC,'°') + ', low ' + metric(day.lowC,'°')}
        >
          <span>{slot.label}</span><Icon /><b>{metric(day.highC,'°')}</b><small>{metric(day.lowC,'°')}</small>
        </button>
      {:else}
        <button disabled aria-label={slot.date + ' · Forecast unavailable'}><span>{slot.label}</span>—</button>
      {/if}
    {/each}
  </div>
  {#if selectedDay}
    <div class="weatherDetail" aria-live="polite" aria-atomic="true">
      <span>{selectedDay.condition}</span>
      <span><span class="sr-only">Chance of precipitation </span><Droplets />{metric(selectedDay.precipitationChancePct,'%')}</span>
      <span><span class="sr-only">Wind speed </span><Wind />{live ? 'Max ' : ''}{metric(selectedDay.windKmh,' km/h')}</span>
    </div>
    {#if live && updatedAt}
      <small class="weatherUpdate">{#if stale}<strong>Stale</strong>{' · '}{/if}Updated {updatedAt}</small>
    {/if}
    {#if detailsOpen}
      <DayDetail day={selectedDay} label={selected.label} {live} {updatedAt} onClose={onCloseDetails} />
    {/if}
  {:else}
    <div class="weatherDetail">Forecast unavailable</div>
  {/if}
</div>

<style>
  a{color:var(--blue);text-underline-offset:2px}
  .weatherUpdate{display:block;margin-top:5px;font-size:12px}
  .weatherUpdate strong{color:var(--ink)}
</style>
