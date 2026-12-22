<script>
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
    now,
    onInspect,
    currentWatts = 0,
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
  const rendererHome = $derived(buildRendererHome(domain, ui))
  const allowed = $derived(climateAllowed(ui.levelId))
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
        {onInspect}
        cameraPose={ui.camera}
        {modelWidth}
        zoom={ui.camera.zoom}
        {onDrag}
        onResize={width => modelWidth = width}
      />
      <PinLayer {domain} {ui} {modelWidth} onActivate={onActivatePin} />
    </div>
    <CameraControls pose={ui.camera} {onTurn} {onReset} {onZoom} />
  </div>
  <ToolBar selectedTool={ui.tool} {allowed} {onTool} />
  <RoomInspector
    {domain}
    {ui}
    {now}
    {pending}
    {currentWatts}
    {onSelectZone}
    {onBrightness}
    {onCover}
    {onStopCover}
    {onClimateMode}
    {onTarget}
    {onToggleLight}
  />
</section>
