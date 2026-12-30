<script setup lang="ts">
import { computed, reactive, ref } from "vue";
import { getToken, setToken, startMatch, streamEvents, isCloudModel, type SseEvent } from "../api";
import Objectives from "../components/Objectives.vue";
import Arena from "../components/Arena.vue";

interface Step {
  turn?: number;
  side?: string;
  intent?: string;
  tool?: string;
  input?: unknown;
  result?: unknown;
}

const token = ref(getToken());
const form = reactive({ target: "labshop", red: "fake:scripted", blue: "fake:scripted", seed: 0, minutes: 0 });
const matchId = ref("");
const status = ref("");
const error = ref("");
const redSteps = ref<Step[]>([]);
const attackerRequestIds = computed(() => {
  const ids = new Set<string>();
  for (const st of redSteps.value as Array<{ result?: { request_id?: string } }>) {
    const id = st?.result?.request_id;
    if (id) ids.add(String(id));
  }
  return [...ids];
});
const blueSteps = ref<Step[]>([]);
const timeline = ref<Step[]>([]);
const alerts = ref<unknown[]>([]);
const gate = ref<unknown[]>([]);
const verdicts = ref<Record<string, unknown> | null>(null);
const objectiveCount = ref(0);
let stop: (() => void) | null = null;

const showPrivacyNotice = computed(() => isCloudModel(form.red) || isCloudModel(form.blue));

function shortResult(step: Step): string {
  const r = step.result;
  if (r == null) return "";
  const text = typeof r === "string" ? r : JSON.stringify(r);
  return text.length > 160 ? text.slice(0, 160) + "…" : text;
}

function onEvent(e: SseEvent): void {
  if (e.kind === "match") objectiveCount.value = (e.data as { objective_count?: number }).objective_count ?? 0;
  else if (e.kind === "status") status.value = (e.data as { status?: string }).status ?? status.value;
  else if (e.kind === "error") error.value = String(e.data);
  else if (e.kind === "verdicts") verdicts.value = e.data as Record<string, unknown>;
  else if (e.kind === "alert") alerts.value.push(e.data);
  else if (e.kind === "gate") gate.value.push(e.data);
  else if (e.kind === "step") {
    const step = e.data as Step;
    timeline.value.push(step);
    if (step.side === "red") redSteps.value.push(step);
    else if (step.side === "blue") blueSteps.value.push(step);
  }
}

async function start(): Promise<void> {
  error.value = "";
  verdicts.value = null;
  redSteps.value = [];
  blueSteps.value = [];
  timeline.value = [];
  alerts.value = [];
  gate.value = [];
  if (stop) stop();
  try {
    setToken(token.value.trim());
    const res = await startMatch({ ...form });
    matchId.value = res.match_id;
    status.value = "running";
    stop = streamEvents(res.match_id, onEvent);
  } catch (err) {
    error.value = String(err);
  }
}
</script>

<template>
  <main>
    <h1>purplebox</h1>

    <form class="start" @submit.prevent="start">
      <label>Dashboard token <input v-model="token" type="password" data-test="token" /></label>
      <label>Target <input v-model="form.target" data-test="target" /></label>
      <label>Red model <input v-model="form.red" data-test="red" /></label>
      <label>Blue model <input v-model="form.blue" data-test="blue" /></label>
      <label>Seed <input v-model.number="form.seed" type="number" data-test="seed" /></label>
      <label>Budget (minutes) <input v-model.number="form.minutes" type="number" data-test="minutes" /></label>
      <button type="submit" data-test="start">Start match</button>
    </form>

    <p v-if="showPrivacyNotice" class="notice" data-test="privacy-notice">
      A cloud model is selected: prompts, logs and target responses are sent to that provider.
    </p>
    <p v-if="error" class="error" data-test="error">{{ error }}</p>
    <p v-if="matchId" class="status">Match {{ matchId }} — {{ status }}</p>

    <Arena :steps="(timeline as any[])" :gate="(gate as any[])" :verdicts="verdicts" :objective-count="objectiveCount" :attacker-request-ids="attackerRequestIds" />

    <section class="split">
      <div class="col red" data-test="red-col">
        <h2>Red</h2>
        <ol>
          <li v-for="(s, i) in redSteps" :key="'r' + i" class="step" data-test="red-step">
            <b>{{ s.tool }}</b> — {{ s.intent }} <span class="res">{{ shortResult(s) }}</span>
          </li>
        </ol>
      </div>
      <div class="col timeline" data-test="timeline">
        <h2>Timeline</h2>
        <ol>
          <li v-for="(s, i) in timeline" :key="'t' + i">{{ s.side }}: {{ s.tool }}</li>
        </ol>
      </div>
      <div class="col blue" data-test="blue-col">
        <h2>Blue</h2>
        <ol>
          <li v-for="(s, i) in blueSteps" :key="'b' + i" class="step" data-test="blue-step">
            <b>{{ s.tool }}</b> — {{ s.intent }} <span class="res">{{ shortResult(s) }}</span>
          </li>
        </ol>
        <h3 v-if="alerts.length">Alerts</h3>
        <ol>
          <li v-for="(a, i) in alerts" :key="'a' + i" data-test="alert">{{ JSON.stringify(a) }}</li>
        </ol>
      </div>
    </section>

    <Objectives :count="objectiveCount" :verdicts="verdicts" />
  </main>
</template>

<style>
main { padding: 1.5rem; }
.start { display: flex; flex-wrap: wrap; gap: 0.75rem; align-items: end; margin-bottom: 1rem; }
.start label { display: flex; flex-direction: column; font-size: 0.85rem; }
.notice { background: #fff3cd; padding: 0.5rem 0.75rem; border-radius: 4px; }
.error { color: #b00020; }
.split { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 1rem; }
.col { border: 1px solid #ddd; border-radius: 6px; padding: 0.75rem; min-height: 8rem; }
.col.red { border-color: #e0b4b4; }
.col.blue { border-color: #b4c6e0; }
.step .res { color: #666; font-family: ui-monospace, monospace; font-size: 0.8rem; }
</style>
