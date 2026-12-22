<script>
  let {message = '', mode = 'Simulated home'} = $props()
</script>

<div class="row feedback"><span aria-live="polite">{message}</span><small>{mode}</small></div>
