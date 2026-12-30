<script>
  import {onMount, tick, untrack} from 'svelte'
  import AuthGate from '../../AuthGate.svelte'
  import Masthead from './Masthead.svelte'
  import Rooms from './Rooms.svelte'
  import Network from './Network.svelte'
  import Janitor from '../janitor/Janitor.svelte'
  import SceneBar from './SceneBar.svelte'
  import ActionFeedback from './ActionFeedback.svelte'
  import EnergyPanel from '../energy/EnergyPanel.svelte'
  import TimeWeatherCard from '../time/TimeWeatherCard.svelte'
  import HousePanel from '../house/HousePanel.svelte'
  import WeekAgenda from '../activity/WeekAgenda.svelte'
  import TaskList from '../activity/TaskList.svelte'
  import NotificationList from '../activity/NotificationList.svelte'
  import SuggestionCard from '../activity/SuggestionCard.svelte'
  import {HomeSession} from '../session/home.svelte.js'
  import {buildEnergyView} from '../domain/viewModel.js'
  import {eventsForDate} from '../domain/fixtures.js'
  import {parisDate, parisHour} from '../domain/time.js'
  import {weatherStatus} from '../domain/weather.js'

  let {session = new HomeSession(), now = () => new Date(), initialView} = $props()
  const views = ['overview', 'lights', 'climate', 'network']
  const scroll = {}
  const filters = $state({lights:'all', climate:'all'})
  let view = $state(untrack(() => route(initialView ?? (typeof window !== 'undefined' && location.hash.slice(1)))))
  let layout = $state(null)
  let inspecting = $state(false)
  let minutes = $state(60)
  let pinAt = $state(null)
  let instant = $state.raw(untrack(() => now()))
  const live = $derived(session.gateway.kind === 'live')
  const weather = $derived(session.weather)
  const status = $derived(weatherStatus(weather, instant.getTime()))
  const forecast = $derived(!live ? session.domain.forecast : status === 'unavailable' ? [] : weather.days)
  const updatedAt = $derived.by(() => {
    if (!live) return session.domain.serverTime
    if (!weather?.updatedAt || status === 'unavailable') return null
    const date = parisDate(weather.updatedAt)
    return (date === parisDate(instant) ? '' : date + ' ') + parisHour(weather.updatedAt)
  })
  const energy = $derived(session.domain.energy)
  const energyView = $derived(buildEnergyView({energy}))
  const agendaEvents = $derived(eventsForDate(session.domain.events, session.ui.agendaDate))
  const litCount = $derived.by(() => {
    if (!live) return session.litCount
    const {connected, needsResync, entities} = session.domain
    if (!connected || needsResync) return null
    let mapped = false
    for (const id in entities) {
      if (entities[id].kind !== 'light') continue
      if (entities[id].reported.quality !== 'ok') return null
      mapped = true
    }
    return mapped ? session.litCount : null
  })

  function route(value) {
    if (Number.isInteger(value)) return views[value] ?? 'overview'
    return views.includes(value) ? value : 'overview'
  }

  async function navigate(value, {replace = false, focusPin = false} = {}) {
    const next = route(value)
    const hash = '#' + next
    if (location.hash !== hash) {
      if (replace) history.replaceState(history.state, '', hash)
      else history.pushState(null, '', hash)
    }
    if (view === next) return
    scroll[view] = window.scrollY
    view = next
    await tick()
    if (!layout || view !== next) return
    if (focusPin) {
      const pin = layout.querySelector('.pin[data-zone][aria-pressed="true"]')
      pin.focus({preventScroll:true})
      pin.scrollIntoView({block:'center', inline:'nearest'})
    } else {
      window.scrollTo(0, scroll[next] ?? 0)
    }
  }

  function followHash() {
    void navigate(location.hash.slice(1), {replace:true})
  }

  function locate(zoneId) {
    const level = session.domain.zones[zoneId].levelId
    if (level !== session.ui.levelId) session.selectLevel(level)
    session.inspectZone(zoneId)
    inspecting = true
    void navigate('overview', {focusPin:true})
  }

  onMount(() => {
    // History traversal must not overwrite the position of the restored view.
    const restoration = history.scrollRestoration
    history.scrollRestoration = 'manual'
    void navigate(view, {replace:true})
    return () => { history.scrollRestoration = restoration }
  })

  function resyncClock() {
    const next = now()
    if (Math.floor(next.getTime()/60000) === Math.floor(instant.getTime()/60000) &&
        weatherStatus(weather, next.getTime()) === status) return
    if (parisDate(next) !== parisDate(instant)) session.rollForecast(next)
    instant = next
  }

  $effect(() => {
    const home = session
    // Reading the initial cursor must not make every delta restart the stream.
    untrack(() => home.start())
    const timer = setInterval(resyncClock,1000)
    return () => {
      clearInterval(timer)
      home.stop()
    }
  })
</script>

<svelte:document onvisibilitychange={resyncClock} />
<svelte:window onpageshow={resyncClock} onhashchange={followHash} onpopstate={followHash} />

{#snippet overview()}
  <EnergyPanel
    {energyView}
    meter={session.meter}
    now={instant.getTime()}
    bind:minutes
    bind:pinAt
    selectedStartUtc={session.ui.selectedEnergyStartUtc}
    onSelect={startUtc => session.selectEnergy(startUtc)}
  />
  <TimeWeatherCard
    {forecast}
    {live}
    city={weather?.city}
    stale={status === 'stale'}
    selectedDate={session.ui.forecastDate}
    onChoose={date => session.selectForecast(date)}
    {instant}
    {updatedAt}
  />
  <HousePanel
    domain={session.domain}
    ui={session.ui}
    bind:inspecting
    now={instant.getTime()}
    onInspect={zoneId => session.inspectZone(zoneId)}
    gridWatts={session.gridWatts}
    hasGrid={session.meter !== null}
    pending={session.pendingForZone(session.ui.selectedZoneId)}
    onLevel={levelId => session.selectLevel(levelId)}
    onPlan={plan => session.setPlan(plan)}
    onTurn={by => session.turnCamera(by)}
    onReset={() => session.turnCamera(0)}
    onZoom={direction => session.zoomCamera(direction)}
    onDrag={gesture => session.dragCamera(gesture)}
    onActivatePin={zoneId => session.activatePin(zoneId)}
    onTool={tool => session.selectTool(tool)}
    onSelectZone={zoneId => session.selectZone(zoneId)}
    onBrightness={(zoneId, value) => session.setBrightness(zoneId, value)}
    onCover={(zoneId, value) => session.setCover(zoneId, value)}
    onStopCover={zoneId => session.stopCover(zoneId)}
    onClimateMode={(zoneId, mode) => session.setClimateMode(zoneId, mode)}
    onTarget={(zoneId, delta) => session.adjustTarget(zoneId, delta)}
    onToggleLight={zoneId => session.toggleLight(zoneId)}
  />
{/snippet}

{#snippet tasks()}
  <TaskList
    tasks={session.tasks}
    onAddTask={text => session.addTask(text)}
    onToggleTask={id => session.toggleTask(id)}
  />
{/snippet}

{#if session.domain.status === 'auth'}
  <AuthGate />
{:else}
  <Masthead {views} {view} onNavigate={navigate} watts={session.watts} {litCount} connection={session.connectionLabel} />
  <div class="layout" class:live class:overview={view === 'overview'} bind:this={layout}>
    {#if view === 'overview'}
      {@render overview()}
    {:else if view === 'network'}
      <Network {session} now={instant.getTime()} />
    {:else}
      <Rooms {session} {view} filter={filters[view]} onFilter={floor => filters[view] = floor} onLocate={locate} />
    {/if}

    <Janitor {session} {view} onNavigate={navigate} />

    {#if view === 'overview'}
      <aside class="side surface" aria-label="Home activity">
        {#if !live}
          <WeekAgenda
            selectedDate={session.ui.agendaDate}
            events={agendaEvents}
            onSelectDate={date => session.selectAgenda(date)}
          />
          {@render tasks()}
        {/if}
        <NotificationList
          notices={session.notices}
          view={session.liveView}
          connection={session.connectionLabel}
          onDismiss={id => session.dismissNotice(id)}
          onNetwork={() => navigate('network')}
        />
        {#if live}
          {@render tasks()}
          <small>Tasks are kept in this session only.</small>
        {:else}
          <SuggestionCard
            suggestion={session.activeSuggestion}
            disabled={!session.domain.writable}
            onApply={() => session.applySuggestion()}
            onDismiss={() => session.dismissSuggestion()}
          />
          <details class="scenes">
            <summary>Scenes</summary>
            <SceneBar disabled={!session.domain.writable} selectedScene={session.ui.scenePreset} onScene={sceneId => session.applyScene(sceneId)} />
          </details>
          <ActionFeedback message={session.ui.message} />
        {/if}
      </aside>
    {/if}
  </div>
  {#if live || view !== 'overview'}
    <div class="sr-only"><ActionFeedback message={session.ui.message} mode={session.connectionLabel} /></div>
  {/if}
{/if}

<style>
  .layout {
    --gap:14px;
    display:flex;
    flex-direction:column;
    flex:1 0 auto;
    min-width:0;
    padding-bottom:var(--janitor-dock-height,84px)
  }
  .layout > :global(:not(.conversation,.dock) :is(button,input,select,a,summary)) {
    scroll-margin-bottom:calc(var(--janitor-dock-height,84px) + 10px)
  }
  .overview > :global(.house),.side{margin-top:var(--gap)}
  .scenes{border-top:1px solid var(--line);padding-top:6px}
  summary{cursor:pointer;line-height:40px;color:var(--blue);font-weight:550}
  @container dashboard (width > 715px) {
    /* Activity follows the composer in source order; only desktop moves it up. */
    .overview {
      display:grid;
      grid-template-columns:minmax(0,1fr) clamp(265px,30%,335px);
      grid-template-rows:auto auto 1fr;
      column-gap:var(--gap)
    }
    .overview > :global(*){grid-column:1/-1}
    .overview > :global(.energyBlock){grid-area:1/1}
    .overview > :global(.timecard){grid-area:1/2}
    .overview > :global(.house){grid-area:2/1}
    .overview > .side{grid-area:2/2}
  }
  @container dashboard (width <= 900px) {
    .layout{--gap:10px}
    .overview{grid-template-columns:minmax(0,1fr) 249px}
  }
  @container dashboard (width <= 715px) {
    .overview > :global(.timecard){margin-bottom:var(--gap)}
    .side{margin-bottom:12px}
  }
</style>
