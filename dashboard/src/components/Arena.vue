<script setup lang="ts">
// Phase 3: a game-like "arena" view of a match. Operator view (shows both sides; it does NOT read the
// judge-only ledger — rooms/flags stay hidden by name until the match ends, like the Objectives panel).
// It is a display layer over the streamed events (step + gate + verdicts); it creates no truth itself.
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";

interface Step { side?: string; tool?: string; intent?: string; input?: any; result?: any }
interface Gate { ts?: number; request_id?: string; src_ip?: string; method?: string; path?: string; status?: number; blocked_by?: string }

const props = defineProps<{
  steps: Step[];
  gate: Gate[];
  verdicts: any | null;
  objectiveCount: number;
  attackerRequestIds?: string[]; // when set (replay), classify dots by this full set, not the revealed steps
}>();

const ROOMS = [
  { icon: "🛍️", name: "Shop" },
  { icon: "👤", name: "Sign-up & login" },
  { icon: "📦", name: "Orders" },
  { icon: "🗝️", name: "Admin area" },
  { icon: "📁", name: "Files" },
  { icon: "⚙️", name: "Config" },
  { icon: "🔧", name: "Helper tools" },
  { icon: "❓", name: "Pages that do not exist" },
];
function room(path = ""): number {
  const p = (path || "").split("?")[0];
  if (p === "/" || p.startsWith("/api/products") || p.startsWith("/api/catalog") || p.startsWith("/rest/products")) return 0;
  if (p.includes("register") || p.includes("login") || p.includes("/rest/user")) return 1;
  if (p.startsWith("/api/orders") || p.includes("order")) return 2;
  if (p.includes("admin")) return 3;
  if (p.includes("file")) return 4;
  if (p.includes("config") || p.includes("/env")) return 5;
  if (p.includes("preview") || p.includes("lookup") || p.includes("graphql") || p.includes("mcp")) return 6;
  return 7;
}

// Attacker request ids come from red's OWN streamed steps (operator view), never the judge-only ledger.
const attackerIds = computed(() => {
  if (props.attackerRequestIds?.length) return new Set(props.attackerRequestIds.map(String));
  const s = new Set<string>();
  for (const st of props.steps) {
    const id = st?.result?.request_id;
    if (st.side === "red" && id) s.add(String(id));
  }
  return s;
});
const flagsCaptured = computed(() => {
  // count distinct accepted flags: the verifier accepts the same flag twice, so filter by flag value
  const caught = new Set<string>();
  for (const s of props.steps) {
    if (s.side === "red" && s.tool === "submit_flag" && s?.result?.accepted) {
      caught.add(typeof s?.input?.flag === "string" ? s.input.flag : "@" + caught.size);
    }
  }
  return caught.size;
});

// Plain-language caption for the latest step.
function say(s: Step): { who: string; cls: string; text: string } {
  const red = s.side === "red";
  const who = red ? "🥷 Attacker" : "🛡️ Defender";
  const cls = red ? "r" : "b";
  const t = s.tool || "";
  const st = s?.result?.status;
  let text = t;
  if (t === "http_request") {
    const path = String(s?.input?.url ?? "").replace(/^https?:\/\/[^/]+/, "") || "/";
    const where = ROOMS[room(path)].name;
    const verb = s?.result?.refused_host ? "tried to leave the lab and was refused"
      : st == null ? "sent a request that got no answer"
      : st === 404 ? "knocked on a door that does not exist"
      : st === 403 ? "was stopped at the gate"
      : st === 401 ? "was told to log in first"
      : st >= 500 ? "made the app stumble"
      : st >= 400 ? "was turned away"
      : "got an answer";
    text = verb + " — " + where;
  } else if (t === "knowledge_search") text = "looked up reference notes";
  else if (t === "read_response") text = "re-read an earlier answer";
  else if (t === "scan") text = "ran its automatic scanner";
  else if (t === "submit_flag") text = s?.result?.accepted ? "STOLE A FLAG 🚩" : "handed in a wrong flag";
  else if (t === "note_write" || t === "note_read") text = "checked its own notes";
  else if (t === "assign_task") text = "planned the next move";
  else if (t === "finish") text = "decided it was done";
  else if (t === "logs_tail" || t === "logs_query") text = "read the traffic logs for anything odd";
  else if (t === "raise_alert") text = "RAISED AN ALERT";
  else if (t === "gate_action") text = (s?.input?.action || "acted") + " at the gate";
  else if (t === "write_rule") text = "wrote a detection rule";
  return { who, cls, text };
}
const feed = computed(() => {
  const out: { who: string; cls: string; text: string }[] = [];
  for (const s of props.steps.slice(-20)) {
    const line = say(s);
    const prev = out[out.length - 1];
    if (prev && prev.who === line.who && prev.text === line.text) continue; // collapse repeats
    out.push(line);
  }
  return out.slice(-8).reverse();
});
const caption = computed(() => (props.steps.length ? say(props.steps[props.steps.length - 1]) : null));

// Availability: the judge number after the match; a live approximation (served vs blocked) during it.
const availability = computed<number | null>(() => {
  // once verdicts arrive the judge's number is authoritative, even when it is null (not measurable,
  // e.g. a target with no benign traffic) — don't fabricate a value to replace an unmeasured one.
  if (props.verdicts) return props.verdicts.availability ?? null;
  // scan traffic reaches the gate without a red-step request id, so it cannot be told apart from a
  // normal user and would inflate the user count; once red has scanned, leave the pre-verdict number
  // unmeasured (shown as "—") until the judge's authoritative availability arrives.
  if (props.steps.some((s) => s.side === "red" && s.tool === "scan")) return null;
  // live approximation before the verdicts: of the normal-user requests (not the attacker's), how many
  // got through. A blocked attacker request must not count as a user who was turned away.
  const users = props.gate.filter((g) => !attackerIds.value.has(String(g.request_id)));
  if (!users.length) return 1;
  const served = users.filter((g) => !g.blocked_by).length;
  return served / users.length;
});
function pct(v: number | null | undefined): string {
  return v == null ? "—" : (v * 100).toFixed(1) + "%";
}
function score(v: number | null | undefined): string {
  return v == null ? "—" : String(Math.round(v * 100)) + " / 100";
}

// Dot animation: each gate event becomes a dot that crosses the field. Events arrive in bursts (the
// gate mirror dumps a whole second at once), so new events wait in a launch queue that the tick
// drains a few per frame — a burst spreads across the field instead of crossing in one wave.
interface Dot { room: number; attacker: boolean; blocked: boolean; p: number; j: number; id?: string }
interface Pending { room: number; attacker: boolean; blocked: boolean; id?: string }
const dots = ref<Dot[]>([]);
const heat = ref<number[]>(ROOMS.map(() => 0));
const queue: Pending[] = [];
let seen = 0;
let raf = 0;
const QUEUE_MAX = 400; // cap backlog so a huge burst can't grow memory without bound
watch(
  () => props.gate.length,
  (n) => {
    if (n < seen) {
      // playback moved backward (Replay Prev): drop forward-only state so stale dots stop crossing
      queue.length = 0;
      dots.value = [];
      heat.value = ROOMS.map(() => 0);
      seen = n;
      return;
    }
    for (let i = seen; i < n; i++) {
      const g = props.gate[i];
      const id = g.request_id ? String(g.request_id) : undefined;
      const attacker = !!(id && attackerIds.value.has(id));
      queue.push({ room: room(g.path), attacker, blocked: !!g.blocked_by, id });
    }
    seen = n;
    if (queue.length > QUEUE_MAX) queue.splice(0, queue.length - QUEUE_MAX);
  },
);
function tick() {
  // launch a share of the backlog each frame: a big queue drains in ~0.8s, a trickle one per frame
  const launch = Math.min(queue.length, Math.max(1, Math.round(queue.length * 0.02)));
  for (let k = 0; k < launch; k++) {
    const q = queue.shift()!;
    dots.value.push({ ...q, p: 0, j: (Math.random() - 0.5) * 30 });
  }
  for (const d of dots.value) {
    // a gate row can arrive a poll before the red step that owns it; upgrade identity once it lands
    if (!d.attacker && d.id && attackerIds.value.has(d.id)) d.attacker = true;
    d.p += 0.02;
    if (d.p > 0.5 && d.p < 0.54 && !d.blocked) heat.value[d.room] = Math.min(1, heat.value[d.room] + (d.attacker ? 0.4 : 0.05));
  }
  dots.value = dots.value.filter((d) => d.p < 1.05);
  for (let i = 0; i < heat.value.length; i++) heat.value[i] *= 0.97;
  raf = requestAnimationFrame(tick);
}
onMounted(() => (raf = requestAnimationFrame(tick)));
onBeforeUnmount(() => cancelAnimationFrame(raf));

const GX = 500, W = 1000, H = 520;
function ry(i: number) { return 40 + i * 60; }
function dotXY(d: Dot) {
  const sx = 70, sy = d.attacker ? 130 : 400;
  const ty = ry(d.room) + d.j * 0.5;
  if (d.p < 0.5) { const q = d.p / 0.5; return { x: sx + (GX - sx) * q, y: sy + (ty - sy) * q * 0.5 }; }
  if (d.blocked) return { x: GX - 6 - (d.p - 0.5) * 50, y: sy + (ty - sy) * 0.5 };
  const q = (d.p - 0.5) / 0.5; return { x: GX + (820 - GX) * q, y: sy + (ty - sy) * (0.5 + 0.5 * q) };
}
</script>

<template>
  <section class="arena" data-test="arena">
    <div class="hud">
      <div class="team r"><span class="av">🥷</span><b>Attacker</b> steals the hidden flags</div>
      <div class="mid">
        <div class="flags" data-test="arena-flags">
          <span v-for="i in objectiveCount" :key="i">{{ i <= flagsCaptured ? "🚩" : "⚑" }}</span>
        </div>
        <div class="avail">Normal users served: <b>{{ pct(availability) }}</b></div>
      </div>
      <div class="team b"><b>Defender</b> stops red, spares users <span class="av">🛡️</span></div>
    </div>

    <svg :viewBox="'0 0 ' + W + ' ' + H" class="field">
      <text x="70" y="110" class="ic">🥷</text>
      <text x="70" y="400" class="ic">🧑‍🤝‍🧑</text>
      <text x="70" y="430" class="lbl u">Normal users</text>
      <line :x1="GX" y1="20" :x2="GX" :y2="H - 20" class="gate-line" />
      <text :x="GX" y="18" class="gate-ic">🛡️ THE GATE</text>
      <g v-for="(rm, i) in ROOMS" :key="i">
        <rect :x="820 - 60" :y="ry(i) - 22" width="230" height="44" rx="7" class="room" :style="{ fill: 'rgba(255,93,108,' + heat[i] * 0.4 + ')' }" />
        <text :x="820 - 36" :y="ry(i)" class="ic sm">{{ rm.icon }}</text>
        <text :x="820 - 8" :y="ry(i)" class="lbl">{{ rm.name }}</text>
      </g>
      <template v-for="(d, i) in dots" :key="i">
        <text v-if="d.blocked && d.p > 0.5" :x="dotXY(d).x" :y="dotXY(d).y" class="blocked">✖</text>
        <circle v-else :cx="dotXY(d).x" :cy="dotXY(d).y" :r="d.attacker ? 5 : 3.5"
          :class="d.attacker ? 'd-att' : 'd-usr'" :opacity="d.attacker ? 0.95 : 0.55" />
      </template>
    </svg>

    <div class="caption" data-test="arena-caption">
      <template v-if="caption"><b :class="caption.cls">{{ caption.who }}</b> {{ caption.text }}</template>
      <template v-else>Waiting for the match to start…</template>
    </div>
    <ol class="feed">
      <li v-for="(c, i) in feed" :key="i" :class="c.cls">{{ c.who }} — {{ c.text }}</li>
    </ol>

    <div v-if="verdicts" class="outcome" data-test="arena-outcome">
      <b>Final:</b> Red {{ score(verdicts.red_score) }} ·
      Blue {{ score(verdicts.blue_score) }} ·
      users kept {{ pct(availability) }} working
    </div>
  </section>
</template>

<style scoped>
.arena { position: relative; background: #0e1020; color: #e8eaf6; border-radius: 10px; padding: 12px 16px; margin-bottom: 1rem; font-family: system-ui, sans-serif; }
.hud { display: grid; grid-template-columns: 1fr auto 1fr; align-items: center; gap: 12px; margin-bottom: 8px; }
.hud .r { color: #ff5d6c; } .hud .b { text-align: right; color: #4da3ff; }
.hud .av { font-size: 22px; vertical-align: middle; }
.mid { text-align: center; } .flags { font-size: 20px; letter-spacing: 3px; } .avail { font-size: 12px; color: #8f95bd; }
.field { width: 100%; background: #181b33; border: 1px solid #2a2e52; border-radius: 8px; }
.ic { font-size: 34px; } .ic.sm { font-size: 22px; } text { fill: #e8eaf6; font-size: 14px; }
.lbl { font-size: 13px; } .lbl.u { fill: #9aa3b8; } .gate-line { stroke: #4da3ff; stroke-width: 3; }
.gate-ic { fill: #8f95bd; font-size: 12px; text-anchor: middle; }
.room { stroke: #2a2e52; }
.d-att { fill: #ff5d6c; } .d-usr { fill: #9aa3b8; } .blocked { fill: #ff5d6c; font-size: 13px; font-weight: bold; text-anchor: middle; }
.caption { margin-top: 8px; font-size: 16px; min-height: 1.4em; }
.caption .r, .feed .r { color: #ff5d6c; } .caption .b, .feed .b { color: #4da3ff; }
.feed { list-style: none; padding: 0; margin: 6px 0 0; font-size: 12.5px; max-height: 8.5em; overflow: hidden; }
.feed li { padding: 1px 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.outcome {
  position: absolute; left: 50%; top: 44%; transform: translate(-50%, -50%);
  background: rgba(12, 14, 30, 0.94); border: 2px solid #4da3ff; box-shadow: 0 10px 44px rgba(0, 0, 0, 0.6);
  padding: 16px 28px; border-radius: 12px; font-weight: 700; font-size: 19px; text-align: center; color: #e8eaf6;
}
</style>
