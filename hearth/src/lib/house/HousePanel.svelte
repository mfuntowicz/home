<script>
  import {ChevronDown} from '@lucide/svelte'
  import LevelBar from './LevelBar.svelte'
  import HouseViewport from './HouseViewport.svelte'
  import PinLayer from './PinLayer.svelte'
  import CameraControls from './CameraControls.svelte'
  import ToolBar from '../controls/ToolBar.svelte'
  import RoomInspector from '../controls/RoomInspector.svelte'
  import {buildRendererHome, climateAllowed} from '../domain/viewModel.js'

  let {
    domain,
    ui,
    inspecting = $bindable(false),
    now,
    onInspect,
    gridWatts = null,
    hasGrid = false,
    pending = '',
    onLevel,
    onPlan,
    onTurn,
    onReset,
    onZoom,
    onDrag,
    onActivatePin,
    onTool,
    onSelectZone,
    onBrightness,
    onCover,
    onStopCover,
    onClimateMode,
    onTarget,
    onToggleLight
  } = $props()

  let modelWidth = $state(340)
  const inspectorId = $props.id()
  const rendererHome = $derived(buildRendererHome(domain, ui))
  const allowed = $derived(climateAllowed(ui.levelId))

  function inspect(zoneId) {
    inspecting = true
    onInspect?.(zoneId)
  }

  function activate(zoneId) {
    inspecting = true
    onActivatePin?.(zoneId)
  }

  function selectTool(tool) {
    if (tool === 'inspect') inspecting = true
    onTool?.(tool)
  }
</script>

<section class="house surface">
  <div class="bar">
    <LevelBar levelId={ui.levelId} {onLevel} />
    <div class="tabs" role="group" aria-label="House view">
      <button aria-pressed={!ui.camera.plan} onclick={() => onPlan?.(false)}>3D</button>
      <button aria-pressed={ui.camera.plan} onclick={() => onPlan?.(true)}>Plan</button>
    </div>
  </div>
  <div class="stage">
    <div class="model">
      <HouseViewport
        {rendererHome}
        levelId={ui.levelId}
        onInspect={inspect}
        cameraPose={ui.camera}
        {modelWidth}
        zoom={ui.camera.zoom}
        {onDrag}
        onResize={width => modelWidth = width}
      />
      <PinLayer {domain} {ui} {modelWidth} {hasGrid} {gridWatts} onActivate={activate} onInspect={inspect} />
    </div>
    <CameraControls pose={ui.camera} {onTurn} {onReset} {onZoom} />
  </div>
  <ToolBar selectedTool={ui.tool} {allowed} onTool={selectTool} />
  <div class="row inspectorHead">
    <button aria-expanded={inspecting} aria-controls={inspectorId} onclick={() => inspecting = !inspecting}>
      {domain.zones[ui.selectedZoneId]?.displayName} · Controls <ChevronDown />
    </button>
    <small>{pending || ui.message}</small>
  </div>
  <div id={inspectorId} hidden={!inspecting}>
    <RoomInspector
      {domain}
      {ui}
      {now}
      {pending}
      {gridWatts}
      {onSelectZone}
      {onBrightness}
      {onCover}
      {onStopCover}
      {onClimateMode}
      {onTarget}
      {onToggleLight}
    />
  </div>
</section>

<style>
  .row.inspectorHead{padding:2px 15px;gap:3px;overflow-wrap:anywhere}
  .inspectorHead button{font-size:13px;color:var(--blue)}
  .inspectorHead button[aria-expanded=true] :global(svg){transform:rotate(180deg)}
  .inspectorHead small{font-size:12px}
</style>
