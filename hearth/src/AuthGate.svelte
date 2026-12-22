<script>
  let {
    title = 'Private Space sign-in',
    message = 'Sign in with the Hugging Face account approved for this Space.',
    href = '/v1/auth/login',
    label = 'Sign in with Hugging Face',
    secondaryHref = '/',
    secondaryLabel = 'Open dashboard'
  } = $props()
</script>

<main class="gate">
  <section class="surface">
    <p class="eyebrow">Hearth · Maison</p>
    <h1>{title}</h1>
    <p>{message}</p>
    <div class="actions">
      <a class="primary" {href}>{label}</a>
      {#if secondaryHref}
        <a class="secondary" href={secondaryHref}>{secondaryLabel}</a>
      {/if}
    </div>
  </section>
</main>

<style>
  .gate {
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 24px;
    background: radial-gradient(ellipse at 50% 35%, #3a506b, #1c2541 58%, #0b132b);
    color: #f0f6ff;
    font: 15px/1.45 "Segoe UI Variable", "Segoe UI", system-ui, sans-serif;
  }
  .surface {
    width: min(100%, 460px);
    border-radius: 20px;
    padding: 28px;
    background: light-dark(#ffffff, #1c2541);
    color: light-dark(#101c37, #f0f6ff);
    box-shadow: 0 18px 45px #05091e55;
  }
  .eyebrow {
    margin: 0 0 8px;
    color: light-dark(#49617d, #b3c5e1);
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.12em;
    text-transform: uppercase;
  }
  h1 {
    margin: 0 0 12px;
    font-size: 24px;
    letter-spacing: -0.03em;
  }
  p {
    margin: 0;
    color: light-dark(#49617d, #b3c5e1);
  }
  .actions {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 22px;
  }
  a {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-height: 40px;
    padding: 0 16px;
    border-radius: 11px;
    font-weight: 600;
    text-decoration: none;
  }
  a:focus-visible {
    outline: 3px solid #6396ef;
    outline-offset: 2px;
  }
  .primary {
    color: #f2f7ff;
    background: #2755a2;
  }
  .secondary {
    color: light-dark(#2755a2, #b6d6ff);
    background: light-dark(#e2eeff, #30466a);
  }
</style>
