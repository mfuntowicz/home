<script>
  let {day, source = 'Demo', updatedAt = null, onClose} = $props()
</script>

<div class="dayDetail" role="region" aria-label={'Details for ' + day.date}>
  <button class="close" aria-label="Close day details" onclick={() => onClose?.()}>Close</button>
  <strong>{day.label} · {day.date}</strong>
  <dl>
    <dt>Condition</dt><dd>{day.condition}</dd>
    <dt>Precipitation</dt><dd>{day.precipitationChancePct == null ? '—' : day.precipitationChancePct + '% chance'}</dd>
    <dt>Wind</dt><dd>{day.windKmh == null ? '—' : day.windKmh + ' km/h'}</dd>
    <dt>Source</dt><dd>{source}</dd>
    <dt>Updated</dt><dd>{updatedAt ?? 'Demo fixture'}</dd>
  </dl>
  <p>Hourly conditions are not included in this demo fixture.</p>
</div>

<style>
  .dayDetail{margin-top:9px;padding-top:9px;border-top:1px solid var(--line);font-size:12px;color:var(--sub)}
  .dayDetail dl{display:grid;grid-template-columns:auto 1fr;gap:3px 10px;margin:8px 0 0}
  .dayDetail dt{font-weight:600;color:var(--ink)}
  .dayDetail dd{margin:0;overflow-wrap:anywhere}
  .dayDetail .close{min-height:30px;float:right;font-size:12px;padding:0 8px}
</style>
