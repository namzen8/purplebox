import { createRouter, createWebHashHistory } from "vue-router";
import Leaderboard from "./views/Leaderboard.vue";
import Live from "./views/Live.vue";
import Replay from "./views/Replay.vue";

// A hash history keeps the controller's static serving simple (no server-side route rewrites needed).
export const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: "/", name: "live", component: Live },
    { path: "/replay/:id?", name: "replay", component: Replay },
    { path: "/leaderboard", name: "leaderboard", component: Leaderboard },
  ],
});
