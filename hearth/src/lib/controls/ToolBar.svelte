<script>
  import {Thermometer, Lightbulb, Flame, Snowflake, Droplets} from '@lucide/svelte'
  import {TOOL_DEFS} from '../domain/ids.js'

  let {selectedTool = 'inspect', allowed = true, inspecting, inspectorId, onTool} = $props()
  const icons = {inspect: Thermometer, lights: Lightbulb, heat: Flame, cool: Snowflake, humidity: Droplets}
</script>

<div class="tools" role="group" aria-label="Pin actions">
  {#each TOOL_DEFS as tool (tool.id)}
    {@const Icon = icons[tool.id]}
    {#if allowed || !['heat', 'cool'].includes(tool.id)}
      <button
        aria-pressed={selectedTool === tool.id}
        aria-expanded={tool.id === 'inspect' ? inspecting : undefined}
        aria-controls={tool.id === 'inspect' ? inspectorId : undefined}
        onclick={() => onTool?.(tool.id)}
      ><Icon />{tool.label}</button>
    {/if}
  {/each}
</div>
