<script>
  import {CalendarDays} from '@lucide/svelte'
  import {AGENDA_WEEK} from '../domain/fixtures.js'

  let {days = AGENDA_WEEK, selectedDate = '', events = [], onSelectDate, monthLabel = 'Dec 2026'} = $props()
</script>

<section aria-label="Week agenda">
  <div class="row"><h2><CalendarDays /> Calendar</h2><small>{monthLabel}</small></div>
  <div class="week" role="group" aria-label="Agenda day">
    {#each days as day (day.date)}
      <button
        aria-pressed={day.date === selectedDate}
        aria-label={day.weekday + ' ' + day.dayNumber + ' December'}
        onclick={() => onSelectDate?.(day.date)}
      >
        <small>{day.weekday.slice(0, 1)}</small><b>{day.dayNumber}</b>
      </button>
    {/each}
  </div>
  {#each events as event (event.id)}
    <div class="event">{#if event.allDay}<span>All day</span>{:else}<time datetime={event.start}>{event.start}</time>{/if}<span>{event.title}</span></div>
  {:else}
    <small>No scheduled events</small>
  {/each}
</section>
