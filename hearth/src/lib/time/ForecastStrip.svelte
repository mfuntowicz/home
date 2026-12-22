<script>
  import {CloudSun, CloudRain, Cloud, Sun, CloudDrizzle, Droplets, Wind} from '@lucide/svelte'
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
    source = 'Demo',
    updatedAt = null
  } = $props()

  const weekday = new Intl.DateTimeFormat('en-GB',{timeZone:'UTC',weekday:'short'})
  const slots = $derived(Array.from({length:5}, (_,i) => {
    const date = addCivilDays(today,i)
    const day = days.find(item => item.date === date)
    const label = i === 0 ? 'Today' : weekday.format(new Date(date + 'T12:00:00Z'))
    return {date,label,day}
  }))
  const selectedDay = $derived(slots.find(slot => slot.date === selectedDate)?.day ?? slots.find(slot => slot.day)?.day)
  const metric = (value,unit) => value == null ? '—' : value + unit
  const icons = {
    'Partly cloudy': CloudSun,
    'Showers': CloudRain,
    'Cloudy': Cloud,
    'Sunny': Sun,
    'Drizzle': CloudDrizzle
  }
  const iconFor = condition => Object.hasOwn(icons,condition) ? icons[condition] : Cloud

  function choose(day) {
    if (day.date === selectedDay?.date && day.date === selectedDate) onShowDetails?.(day.date)
    else onChoose?.(day.date)
  }
</script>

<div class="forecast">
  <div class="row"><h2>Forecast</h2><small>{source} · °C</small></div>
  <div class="daystrip" role="group" aria-label="Five-day forecast">
    {#each slots as slot (slot.date)}
      {@const day = slot.day}
      {#if day}
        {@const Icon = iconFor(day.condition)}
        <button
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
      <span><span class="sr-only">Chance of rain </span><Droplets />{metric(selectedDay.precipitationChancePct,'%')}</span>
      <span><span class="sr-only">Wind speed </span><Wind />{metric(selectedDay.windKmh,' km/h')}</span>
    </div>
    {#if detailsOpen}
      <DayDetail day={selectedDay} {source} {updatedAt} onClose={onCloseDetails} />
    {/if}
  {:else}
    <div class="weatherDetail">Forecast unavailable</div>
  {/if}
</div>
