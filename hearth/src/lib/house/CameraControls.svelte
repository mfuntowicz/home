<script>
  import {RotateCcw, RotateCw, Scan, Minus, Plus} from '@lucide/svelte'
  let {pose, onTurn, onReset, onZoom} = $props()
</script>

<div class="rotate" role="group" aria-label="Camera controls">
  <button aria-label="Rotate left" onclick={() => onTurn?.(-30)}><RotateCcw /></button>
  <button aria-label="Reset camera" onclick={() => onReset?.()}><Scan /></button>
  <button aria-label="Rotate right" onclick={() => onTurn?.(30)}><RotateCw /></button>
  <button aria-label="Zoom out" disabled={pose.zoom <= 1} onclick={() => onZoom?.('out')}><Minus /></button>
  <button aria-label="Zoom in" disabled={pose.zoom >= 2.5} onclick={() => onZoom?.('in')}><Plus /></button>
  <button aria-label="Fit view" onclick={() => onZoom?.('fit')}>Fit</button>
</div>
