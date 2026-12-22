<script lang="ts">
  import { getRemoteAssertion, parseApprovalRequest } from "$lib/webauthn";

  let request = $state("");
  let assertion = $state("");
  let error = $state("");
  let busy = $state(false);

  async function sign(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = assertion = "";
    try {
      const approval = parseApprovalRequest(request);
      assertion = JSON.stringify(await getRemoteAssertion(approval));
      request = "";
    } catch (cause) {
      error = cause instanceof Error ? cause.message : "The remote passkey request failed.";
    } finally {
      busy = false;
    }
  }
</script>

<section class="panel" aria-label="Space passkey">
  <h3>Space passkey</h3>
  <p>
    Only sign a request you just started on your local dashboard. Use the separate
    remote passkey, never your local owner passkey or console code. The board
    checks your response and the owner must approve the grant locally.
  </p>
  {#if assertion}
    <label>
      Copy this response back to the local dashboard before the challenge expires.
      <textarea readonly rows="5" value={assertion} onfocus={(event) => event.currentTarget.select()}></textarea>
    </label>
    <button type="button" onclick={() => (assertion = "")}>Clear response</button>
  {:else}
    <form onsubmit={sign}>
      <label>
        Approval request from the local dashboard
        <textarea required rows="4" maxlength="8192" spellcheck="false" autocomplete="off" bind:value={request} disabled={busy}></textarea>
      </label>
      {#if error}<p class="error" role="alert">{error}</p>{/if}
      <button type="submit" disabled={busy || !request}>
        {busy ? "Waiting for passkey…" : "Use Space passkey"}
      </button>
    </form>
  {/if}
</section>

<style>
  label {
    display: grid;
    gap: 0.5rem;
    margin-bottom: 0.5rem;
  }
</style>
