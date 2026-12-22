<script>
  import {LEVEL_DEFS} from '../domain/ids.js'
  let {levelId = 'ground', onLevel} = $props()
</script>

<div class="levels" role="group" aria-label="Floor">
  {#each LEVEL_DEFS as level (level.id)}
    <button aria-pressed={level.id === levelId} onclick={() => onLevel?.(level.id)}>{level.label}</button>
  {/each}
</div>
