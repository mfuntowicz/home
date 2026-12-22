<script>
  import {House, Film, Moon, Power} from '@lucide/svelte'
  import {SCENE_DEFS} from '../domain/ids.js'
  let {scenes = SCENE_DEFS, selectedScene = '', disabled = false, onScene} = $props()
  const icons = {welcome: House, movie: Film, night: Moon, 'all-off': Power}
</script>

<div class="presets" role="group" aria-label="Home scenes">
  {#each scenes as scene (scene.id)}
    {@const Icon = icons[scene.id]}
    <button {disabled} aria-pressed={selectedScene === scene.id} onclick={() => onScene?.(scene.id)}>
      <Icon />{scene.label}
    </button>
  {/each}
</div>
