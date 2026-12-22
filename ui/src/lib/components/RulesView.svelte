<script lang="ts">
  import { onMount } from "svelte";
  import { ApiError, type HomeClient } from "$lib/api";
  import { parseStrictJson } from "$lib/json";
  import type { Rule } from "$lib/types";
  import { validateRule } from "$lib/validate";

  interface Props {
    client: HomeClient;
  }

  let { client }: Props = $props();

  const NEW_RULE_TEMPLATE = `{
  "v": 1,
  "id": "new-rule",
  "when": { "cap": "sensor-1", "becomes": true },
  "then": [ { "cap": "lamp-1", "set": true } ]
}`;

  let rules = $state<Rule[]>([]);
  let revisions = $state<Record<string, string>>({});
  let loading = $state(false);
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);
  let editorText = $state("");
  let expectedRevision = $state("");
  let editorOpen = $state(false);
  let saving = $state(false);

  let editorRuleId = $derived.by(() => {
    try {
      const candidate = parseStrictJson(editorText);
      if (
        typeof candidate === "object" &&
        candidate !== null &&
        !Array.isArray(candidate) &&
        "id" in candidate &&
        typeof candidate.id === "string"
      ) {
        return candidate.id;
      }
    } catch {
      return null;
    }
    return null;
  });

  let editableExistingRule = $derived(
    rules.find((rule) => rule.id === editorRuleId),
  );

  function describeError(cause: unknown): string {
    if (cause instanceof ApiError) {
      return `${cause.status} ${cause.code}: ${cause.message}`;
    }
    return cause instanceof Error ? cause.message : "Request failed.";
  }

  async function loadRules(): Promise<void> {
    loading = true;
    error = null;
    try {
      const response = await client.getRules();
      rules = response.rules;
      revisions = response.revisions;
    } catch (cause) {
      error = describeError(cause);
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void loadRules();
  });

  function editRule(rule: Rule): void {
    editorOpen = true;
    editorText = JSON.stringify(rule, null, 2);
    expectedRevision = revisions[rule.id] ?? "";
    notice = null;
    error = null;
  }

  function newRule(): void {
    editorOpen = true;
    editorText = NEW_RULE_TEMPLATE;
    expectedRevision = "0";
    notice = null;
    error = null;
  }

  async function saveRule(): Promise<void> {
    error = null;
    notice = null;
    let rule: Rule;
    try {
      const parsed = parseStrictJson(editorText);
      rule = validateRule(parsed);
    } catch (cause) {
      error = describeError(cause);
      return;
    }
    if (expectedRevision.length === 0) {
      error = "Enter the current expected revision (use 0 to create a new rule).";
      return;
    }
    saving = true;
    try {
      const response = await client.putRule(rule.id, {
        expected_revision: expectedRevision,
        rule,
      });
      const index = rules.findIndex((item) => item.id === response.rule.id);
      if (index === -1) {
        rules = [...rules, response.rule];
      } else {
        rules = rules.map((item, itemIndex) =>
          itemIndex === index ? response.rule : item,
        );
      }
      revisions = { ...revisions, [response.rule.id]: response.revision };
      expectedRevision = response.revision;
      editorText = JSON.stringify(response.rule, null, 2);
      notice = `Saved ${response.rule.id} at revision ${response.revision}.`;
    } catch (cause) {
      error = describeError(cause);
    } finally {
      saving = false;
    }
  }

  async function deleteRule(rule: Rule): Promise<void> {
    if (expectedRevision.length === 0) {
      error = "Enter the current expected revision before deleting.";
      return;
    }
    saving = true;
    error = null;
    notice = null;
    try {
      await client.deleteRule(rule.id, {
        expected_revision: expectedRevision,
      });
      rules = rules.filter((item) => item.id !== rule.id);
      const nextRevisions = { ...revisions };
      delete nextRevisions[rule.id];
      revisions = nextRevisions;
      editorOpen = false;
      editorText = "";
      expectedRevision = "";
      notice = `Deleted ${rule.id}.`;
    } catch (cause) {
      error = describeError(cause);
    } finally {
      saving = false;
    }
  }
</script>

<div class="view">
  <header class="view-head">
    <h2>Rules</h2>
    <div class="row">
      <button type="button" onclick={() => void loadRules()} disabled={loading}>
        {loading ? "Refreshing…" : "Refresh"}
      </button>
      <button type="button" onclick={newRule}>New rule</button>
    </div>
  </header>

  {#if error}
    <p class="error" role="alert">{error}</p>
  {/if}
  {#if notice}
    <p class="notice" role="status">{notice}</p>
  {/if}

  {#if editorOpen}
    <section class="panel" aria-label="Rule editor">
      <h3>Rule definition (JSON)</h3>
      <p class="hint">
        Rules are versioned JSON; no scripts are accepted. Optimistic
        concurrency requires the expected revision (0 creates a new rule).
      </p>
      <label class="field">
        <span>Expected revision</span>
        <input
          type="text"
          inputmode="numeric"
          bind:value={expectedRevision}
          placeholder="0"
          disabled={saving}
        />
      </label>
      <label class="field">
        <span>Rule JSON</span>
        <textarea rows="14" bind:value={editorText} disabled={saving}></textarea>
      </label>
      <div class="row">
        <button type="button" disabled={saving} onclick={() => void saveRule()}>
          {saving ? "Saving…" : "Save rule"}
        </button>
        {#if editableExistingRule}
          <button
            type="button"
            disabled={saving}
            onclick={() => void deleteRule(editableExistingRule)}
          >
            Delete rule
          </button>
        {/if}
        <button type="button" disabled={saving} onclick={() => (editorOpen = false)}>
          Close
        </button>
      </div>
    </section>
  {/if}

  <section class="panel" aria-label="Stored rules">
    <h3>Stored rules</h3>
    {#if rules.length === 0}
      <p class="hint">No rules are stored.</p>
    {/if}
    {#each rules as rule (rule.id)}
      <article class="rule-card">
        <header class="candidate-head">
          <strong>{rule.id}</strong>
          {#if revisions[rule.id]}
            <span class="badge">revision {revisions[rule.id]}</span>
          {/if}
        </header>
        <pre class="rule-json">{JSON.stringify(rule, null, 2)}</pre>
        <button type="button" onclick={() => editRule(rule)}>Edit</button>
      </article>
    {/each}
  </section>
</div>
