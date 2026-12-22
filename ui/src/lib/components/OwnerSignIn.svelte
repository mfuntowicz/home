<script lang="ts">
  import type { HomeClient } from "$lib/api";

  interface Props {
    client: HomeClient;
    enrolled: boolean;
    onAuthenticated: () => void;
  }

  let { client, enrolled, onAuthenticated }: Props = $props();
  let recovering = $state(false);
  let registering = $derived(!enrolled || recovering);
  let code = $state("");
  let busy = $state(false);
  let error = $state("");

  async function authenticate(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = "";
    try {
      if (recovering) await client.recover(code);
      else if (!enrolled) await client.enroll(code);
      else await client.login();
      onAuthenticated();
    } catch (cause) {
      if (cause instanceof DOMException && cause.name === "NotAllowedError") {
        error = "The passkey prompt was cancelled or timed out.";
      } else if (cause instanceof DOMException && cause.name === "SecurityError") {
        error = "Open the configured, trusted HTTPS address for this home.";
      } else {
        error = cause instanceof Error ? cause.message : "Could not sign in.";
      }
    } finally {
      code = "";
      busy = false;
    }
  }
</script>

<section class="owner-access" aria-labelledby="owner-heading">
  <h2 id="owner-heading">
    {recovering ? "Recover local access" : enrolled ? "Local owner sign-in" : "Set up the local owner"}
  </h2>
  <form onsubmit={authenticate}>
    {#if registering}
      {#if recovering}
        <p>Replacing the owner passkey signs out all existing sessions, including other devices.</p>
      {/if}
      <p>
        Enter the single-use code shown on the board console. It expires after five minutes.
        Finish the passkey prompt within one minute. If you cancel, get a fresh code.
      </p>
      <label>
        Console code
        <input
          type="password"
          required
          maxlength="256"
          autocomplete="one-time-code"
          bind:value={code}
          disabled={busy}
        />
      </label>
    {:else}
      <p>Use your owner passkey. Local sign-in and recovery work without Internet access.</p>
    {/if}
    {#if error}<p class="error" role="alert">{error}</p>{/if}
    <div class="row">
      <button type="submit" disabled={busy || (registering && !code)}>
        {busy ? "Waiting for passkey…" : recovering ? "Replace passkey" : enrolled ? "Sign in with passkey" : "Create owner passkey"}
      </button>
      {#if enrolled}
        <button type="button" disabled={busy} onclick={() => {
          recovering = !recovering;
          code = "";
          error = "";
        }}>
          {recovering ? "Back to sign-in" : "Recover with console code"}
        </button>
      {/if}
    </div>
  </form>
</section>

<style>
  .owner-access {
    max-width: 32rem;
    margin: 3rem auto;
    background: white;
    border: 1px solid #d3dae3;
    border-radius: 0.6rem;
    padding: 1.25rem;
  }

  label {
    display: grid;
    gap: 0.25rem;
    margin: 1rem 0;
  }

  button[type="submit"] {
    background: #1c2430;
    color: white;
  }
</style>
