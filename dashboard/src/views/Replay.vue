<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { useRoute } from "vue-router";
import { getToken, setToken, streamEvents, type SseEvent } from "../api";
import Objectives from "../components/Objectives.vue";
import Arena from "../components/Arena.vue";

interface Step {
  side?: string;
  tool?: string;
  intent?: string;
}

const route = useRoute();
const token = ref(getToken());
const runId = ref(String(route.params.id ?? ""));
const steps = ref<Step[]>([]);
const gate = ref<unknown[]>([]);
const verdicts = ref<Record<string, unknown> | null>(null);
const objectiveCount = ref(0);
const cursor = ref(0);
const playing = ref(false);
const speed = ref(1);
const showVerdicts = ref(false);
const error = ref("");
let stop: (() => void) | null = null;
let timer: ReturnType<typeof setInterval> | null = null;

const shown = computed(() => steps.value.slice(0, cursor.value));
const atEnd = computed(() => cursor.value >= steps.value.length);
// Reveal gate traffic in step with the cursor so the arena animates in sync with playback instead of
// bursting every dot at load; the final verdicts (the outcome overlay) appear only at the end.
const gateShown = computed(() =>
  steps.value.length ? gate.value.slice(0, Math.ceil((gate.value.length * cursor.value) / steps.value.length)) : [],
);
const arenaVerdicts = computed(() => (atEnd.value ? verdicts.value : null));
// classify dots from every loaded red step, not just the revealed ones: gate rows are revealed
// proportionally and can arrive before their step, which would otherwise mislabel attacker traffic.
const attackerRequestIds = computed(() => {
  const ids = new Set<string>();
  for (const st of steps.value as Array<{ side?: string; result?: { request_id?: string } }>) {
    const id = st?.result?.request_id;
    if (st.side === "red" && id) ids.add(String(id));
  }
  return [...ids];
});

function onEvent(e: SseEvent): void {
  if (e.kind === "match") objectiveCount.value = (e.data as { objective_count?: number }).objective_count ?? 0;
  else if (e.kind === "step") steps.value.push(e.data as Step);
  else if (e.kind === "gate") gate.value.push(e.data);
  else if (e.kind === "verdicts") verdicts.value = e.data as Record<string, unknown>;
  else if (e.kind === "error") error.value = String(e.data);
}

function pause(): void {
  playing.value = false;
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}
function next(): void {
  if (!atEnd.value) cursor.value++;
}
function prev(): void {
  if (cursor.value > 0) cursor.value--;
}
function play(): void {
  if (playing.value) return;
  playing.value = true;
  timer = setInterval(() => (atEnd.value ? pause() : cursor.value++), 600 / speed.value);
}
function jumpToVerdicts(): void {
  pause();
  cursor.value = steps.value.length; // land on the final step, where the verdicts belong
  showVerdicts.value = true;
}

async function load(): Promise<void> {
  error.value = "";
  steps.value = [];
  gate.value = [];
  verdicts.value = null;
  cursor.value = 0;
  showVerdicts.value = false;
  pause();
  setToken(token.value.trim());
  if (stop) stop();
  if (runId.value) stop = streamEvents(runId.value, onEvent);
}

watch(
  () => route.params.id,
  (id) => {
    runId.value = String(id ?? "");
    void load();
  },
);
if (runId.value) void load();
onBeforeUnmount(() => {
  pause();
  if (stop) stop();
});
</script>

<template>
  <main>
    <h1>Replay</h1>
    <form class="load" @submit.prevent="load">
      <label>Token <input v-model="token" type="password" data-test="token" /></label>
      <label>Match id <input v-model="runId" data-test="run-id" /></label>
      <button type="submit" data-test="load">Load</button>
    </form>
    <p v-if="error" class="error" data-test="error">{{ error }}</p>

    <Arena :steps="(shown as any[])" :gate="(gateShown as any[])" :verdicts="arenaVerdicts" :objective-count="objectiveCount" :attacker-request-ids="attackerRequestIds" />

    <div v-if="steps.length" class="controls">
      <button data-test="prev" @click="prev">Prev</button>
      <button v-if="!playing" data-test="play" @click="play">Play</button>
      <button v-else data-test="pause" @click="pause">Pause</button>
      <button data-test="next" @click="next">Next</button>
      <label>Speed
        <select v-model.number="speed" data-test="speed">
          <option :value="1">1x</option>
          <option :value="2">2x</option>
          <option :value="4">4x</option>
        </select>
      </label>
      <button data-test="jump-verdicts" @click="jumpToVerdicts">Jump to verdicts</button>
      <span data-test="cursor">{{ cursor }} / {{ steps.length }}</span>
    </div>

    <ol class="timeline" data-test="timeline">
      <li v-for="(s, i) in shown" :key="i" data-test="step">{{ s.side }}: <b>{{ s.tool }}</b> — {{ s.intent }}</li>
    </ol>

    <Objectives v-if="showVerdicts" :count="objectiveCount" :verdicts="verdicts" />
  </main>
</template>

<style>
main { padding: 1.5rem; }
.load { display: flex; gap: 0.75rem; align-items: end; margin-bottom: 1rem; }
.controls { display: flex; gap: 0.5rem; align-items: center; margin: 1rem 0; }
.timeline li { list-style: none; padding: 0.15rem 0; }
.error { color: #b00020; }
</style>
