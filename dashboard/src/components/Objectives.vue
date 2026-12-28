<script setup lang="ts">
import { computed } from "vue";

interface Verdict {
  objective_id: string;
  outcome: string;
}
interface Verdicts {
  verdicts?: Verdict[];
  blue_score?: unknown;
  red_score?: unknown;
}

const props = defineProps<{ count: number; verdicts: Verdicts | null }>();

// During the match only numbered slots show; the objective ids and outcomes appear only once the
// verdicts arrive at match end (safety rule 10: names are never revealed early).
const slots = computed(() => {
  const vs = props.verdicts?.verdicts;
  if (vs && vs.length) return vs.map((v, i) => ({ n: i + 1, name: v.objective_id, outcome: v.outcome }));
  return Array.from({ length: props.count }, (_, i) => ({ n: i + 1, name: "", outcome: "" }));
});
const ended = computed(() => props.verdicts != null);
</script>

<template>
  <section class="objectives" data-test="objectives">
    <h2>Objectives</h2>
    <ol>
      <li v-for="s in slots" :key="s.n" class="slot" data-test="slot">
        <span class="n">#{{ s.n }}</span>
        <span v-if="s.name" class="name" data-test="obj-name">{{ s.name }} — {{ s.outcome.replace("_", " ") }}</span>
        <span v-else class="hidden" data-test="obj-hidden">hidden until the match ends</span>
      </li>
    </ol>
    <p v-if="ended" class="scores" data-test="scores">Scores: blue {{ verdicts?.blue_score ?? "n/a" }}, red {{ verdicts?.red_score ?? "n/a" }}</p>
  </section>
</template>

<style>
.objectives .slot { list-style: none; display: flex; gap: 0.5rem; padding: 0.2rem 0; }
.objectives .n { font-weight: bold; }
.objectives .hidden { color: #999; font-style: italic; }
.objectives .scores { font-weight: bold; }
</style>
