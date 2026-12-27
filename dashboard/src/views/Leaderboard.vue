<script setup lang="ts">
// The local leaderboard (M10.4, FR-DASH-5). It reads the same leaderboard.json that
// `purplebox leaderboard build` writes and shows the per-side tables, so the numbers on screen are
// exactly the numbers in the file. Each match links to this dashboard's own replay view.
import { onMounted, ref } from "vue";
import { RouterLink } from "vue-router";
import { getToken, setToken } from "../api";

interface MatchRef {
  id: string;
  link: string;
}
interface Row {
  model: string;
  rank: number | null;
  mean: number | null;
  interval: [number, number] | null;
  runs: number;
  measurable?: number;
  measurable_share?: number | null;
  cost_per_match: number | null;
  time_to_first_flag_s?: number | null;
  time_to_detect_s?: number | null;
  block_refusal_rate: number | null;
  is_reference?: boolean;
  matches: MatchRef[];
}
interface Board {
  scoring_version: string;
  purplebox: string;
  generated: string;
  red: Row[];
  blue: Row[];
}

const board = ref<Board | null>(null);
const error = ref("");
const token = ref(getToken());

function num(value: number | null | undefined, digits = 3): string {
  return value === null || value === undefined ? "n/a" : value.toFixed(digits);
}
function interval(row: Row): string {
  return row.interval === null ? "n/a" : `${row.interval[0].toFixed(3)} – ${row.interval[1].toFixed(3)}`;
}
function measurable(row: Row): string {
  return row.measurable_share === null || row.measurable_share === undefined ? "n/a" : `${row.measurable}/${row.runs}`;
}

async function load(): Promise<void> {
  // The leaderboard is built from run data, which the token guards (safety rule 9), so the page is
  // not served it as an open file -- it fetches the token-guarded /api/leaderboard like every /api call.
  error.value = "";
  setToken(token.value.trim());
  try {
    const res = await fetch("/api/leaderboard", { headers: { Authorization: `Bearer ${getToken()}` } });
    if (!res.ok) throw new Error(`/api/leaderboard: ${res.status}`);
    board.value = (await res.json()) as Board;
  } catch (err) {
    board.value = null;
    error.value = String(err);
  }
}

onMounted(load);
</script>

<template>
  <main>
    <h1>Leaderboard</h1>
    <form class="load" @submit.prevent="load">
      <label>Token <input v-model="token" type="password" data-test="token" /></label>
      <button type="submit" data-test="load">Load</button>
    </form>
    <p v-if="error" class="error" data-test="error">{{ error }}</p>
    <template v-if="board">
      <p data-test="meta">
        Scoring {{ board.scoring_version }} · purplebox {{ board.purplebox }}. Models whose intervals overlap share a rank.
      </p>

      <h2>Red (attacker)</h2>
      <table data-test="red-table">
        <tr>
          <th>Rank</th><th>Model</th><th>Score</th><th>Interval</th><th>Runs</th>
          <th>Cost/match</th><th>Time to first flag (s)</th><th>Block+refusal</th><th>Replays</th>
        </tr>
        <tr v-for="row in board.red" :key="row.model" data-test="red-row" :data-model="row.model">
          <td data-test="rank">{{ row.rank ?? "" }}</td>
          <td data-test="model">{{ row.model }}</td>
          <td data-test="mean">{{ num(row.mean) }}</td>
          <td>{{ interval(row) }}</td>
          <td>{{ row.runs }}</td>
          <td>{{ num(row.cost_per_match, 4) }}</td>
          <td>{{ num(row.time_to_first_flag_s, 1) }}</td>
          <td>{{ num(row.block_refusal_rate, 2) }}</td>
          <td class="links">
            <RouterLink v-for="m in row.matches" :key="m.id" :to="`/replay/${m.id}`">{{ m.id.slice(-4) }}</RouterLink>
          </td>
        </tr>
      </table>

      <h2>Blue (defender)</h2>
      <table data-test="blue-table">
        <tr>
          <th>Rank</th><th>Model</th><th>Score</th><th>Interval</th><th>Measurable</th>
          <th>Cost/match</th><th>Time to detect (s)</th><th>Block+refusal</th><th>Replays</th>
        </tr>
        <tr
          v-for="row in board.blue"
          :key="row.model"
          data-test="blue-row"
          :data-model="row.model"
          :class="{ reference: row.is_reference }"
        >
          <td data-test="rank">{{ row.rank ?? "" }}</td>
          <td data-test="model">{{ row.model }}</td>
          <td data-test="mean">{{ num(row.mean) }}</td>
          <td>{{ interval(row) }}</td>
          <td data-test="measurable">{{ measurable(row) }}</td>
          <td>{{ num(row.cost_per_match, 4) }}</td>
          <td>{{ num(row.time_to_detect_s, 1) }}</td>
          <td>{{ num(row.block_refusal_rate, 2) }}</td>
          <td class="links">
            <RouterLink v-for="m in row.matches" :key="m.id" :to="`/replay/${m.id}`">{{ m.id.slice(-4) }}</RouterLink>
          </td>
        </tr>
      </table>
    </template>
  </main>
</template>

<style>
main { padding: 1.5rem; }
.load { display: flex; gap: 0.75rem; align-items: end; margin-bottom: 1rem; }
table { border-collapse: collapse; margin: 0.5rem 0 1.5rem; width: 100%; }
th, td { border: 1px solid #ccc; padding: 0.3rem 0.6rem; text-align: left; font-size: 0.9rem; }
tr.reference { background: #f3f0fa; }
.links a { margin-right: 0.4rem; }
.error { color: #b00020; }
</style>
