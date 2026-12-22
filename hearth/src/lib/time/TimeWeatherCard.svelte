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
    source = 'Demo',
    updatedAt = null
  } = $props()

  const clock = $derived(clockAt(instant))
  const today = $derived(parisDate(instant))
  let openedDate = $state(null)
  const detailsOpen = $derived(openedDate !== null && openedDate === selectedDate)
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

<section class="timecard surface" aria-label="Paris time and sample forecast" bind:this={card}>
  <ClockFace {clock} />
  <ForecastStrip
    days={forecast}
    {today}
    {selectedDate}
    onChoose={date => { openedDate = null; onChoose?.(date) }}
    {detailsOpen}
    onShowDetails={date => openedDate = date}
    onCloseDetails={closeDetails}
    {source}
    {updatedAt}
  />
</section>
