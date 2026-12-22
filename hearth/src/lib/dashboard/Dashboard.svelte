<script>
  import {untrack} from 'svelte'
  import Masthead from './Masthead.svelte'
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
  import {parisDate} from '../domain/time.js'

  // Dashboard owns the selected view, gateway and one reactive home session.
  // Child components receive values and callbacks, never duplicate state.
  let {session = new HomeSession(), now = () => new Date()} = $props()
  let instant = $state.raw(untrack(() => now()))
  const energy = $derived(session.domain.energy)
  const energyView = $derived(buildEnergyView({energy}))
  const agendaEvents = $derived(eventsForDate(session.domain.events, session.ui.agendaDate))

  function resyncClock() {
    const next = now()
    if (Math.floor(next.getTime()/60000) === Math.floor(instant.getTime()/60000)) return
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
<svelte:window onpageshow={resyncClock} />

<Masthead watts={session.watts} litCount={session.litCount} connection={session.connectionLabel} />

<div class="layout">
  <EnergyPanel
    {energyView}
    selectedStartUtc={session.ui.selectedEnergyStartUtc}
    onSelect={startUtc => session.selectEnergy(startUtc)}
  />
  <TimeWeatherCard
    forecast={session.domain.forecast}
    selectedDate={session.ui.forecastDate}
    onChoose={date => session.selectForecast(date)}
    {instant}
    updatedAt={session.domain.serverTime}
    source={session.gateway.kind === 'fixture' ? 'Demo' : 'Live'}
  />
  <HousePanel
    domain={session.domain}
    ui={session.ui}
    now={instant.getTime()}
    onInspect={zoneId => session.inspectZone(zoneId)}
    currentWatts={session.watts}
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
  <aside class="side surface">
    <WeekAgenda
      selectedDate={session.ui.agendaDate}
      events={agendaEvents}
      onSelectDate={date => session.selectAgenda(date)}
    />
    <TaskList
      tasks={session.tasks}
      onAddTask={text => session.addTask(text)}
      onToggleTask={id => session.toggleTask(id)}
    />
    <NotificationList notices={session.notices} onDismiss={id => session.dismissNotice(id)} />
    <SuggestionCard
      suggestion={session.activeSuggestion}
      disabled={!session.domain.writable}
      source={session.gateway.kind === 'fixture' ? 'Demo' : 'Live'}
      onApply={() => session.applySuggestion()}
      onDismiss={() => session.dismissSuggestion()}
    />
  </aside>
</div>

<footer>
  <SceneBar disabled={!session.domain.writable} selectedScene={session.ui.scenePreset} onScene={sceneId => session.applyScene(sceneId)} />
  <ActionFeedback message={session.ui.message} mode={session.gateway.kind === 'fixture' ? 'Simulated home' : 'Ventuno read-only'} />
</footer>
