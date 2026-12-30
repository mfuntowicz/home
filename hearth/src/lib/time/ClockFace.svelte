<script>
  let {clock, city} = $props()
</script>

<div class="timeRow">
  <div class="clocktext">
    <small>{city}</small>
    <time datetime={clock.time}>{clock.time}</time>
    <span>{clock.day}</span>
  </div>
  <div class="dial" aria-hidden="true">
    <i class="short" style={'transform:rotate(' + clock.shortHand + 'deg)'}></i>
    <i class="long" style={'transform:rotate(' + clock.longHand + 'deg)'}></i>
  </div>
</div>
