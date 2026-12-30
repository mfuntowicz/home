<script>
  import {tick} from 'svelte'
  import ClockFace from './ClockFace.svelte'
  import ForecastStrip from './ForecastStrip.svelte'
  import {clockAt, parisDate} from '../domain/time.js'

  let {
    forecast = [],
    selectedDate = '',
    onChoose,
    instant,
    live = false,
    city = null,
    stale = false,
    updatedAt = null
  } = $props()

  const clock = $derived(clockAt(instant))
  const today = $derived(parisDate(instant))
  let openedDate = $state(null)
  const detailsOpen = $derived(openedDate !== null && openedDate === selectedDate && forecast.length > 0)
  let card = $state(null)

  function escape(event) {
    if (!detailsOpen || event.key !== 'Escape') return
    event.preventDefault()
    void closeDetails()
  }

  async function closeDetails() {
    openedDate = null
    await tick()
    card?.querySelector('.daystrip button[aria-pressed="true"]')?.focus()
  }
</script>

<svelte:window onkeydown={escape} />

<section class="timecard surface" aria-label={live ? 'Home time and forecast' : 'Paris time and sample forecast'} bind:this={card}>
  <ClockFace {clock} city={live ? city ?? 'Home time' : 'Paris'} />
  <ForecastStrip
    days={forecast}
    {today}
    {selectedDate}
    onChoose={date => { openedDate = null; onChoose?.(date) }}
    {detailsOpen}
    onShowDetails={date => openedDate = date}
    onCloseDetails={closeDetails}
    {live}
    {stale}
    {updatedAt}
  />
</section>
