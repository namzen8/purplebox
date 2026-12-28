<script setup lang="ts">
import { RouterLink, RouterView } from "vue-router";
</script>

<template>
  <nav class="top">
    <RouterLink to="/" data-test="nav-live">Live</RouterLink>
    <RouterLink to="/replay" data-test="nav-replay">Replay</RouterLink>
    <RouterLink to="/leaderboard" data-test="nav-leaderboard">Leaderboard</RouterLink>
  </nav>
  <RouterView />
</template>

<style>
body { font-family: system-ui, sans-serif; margin: 0; }
nav.top { display: flex; gap: 1rem; padding: 0.75rem 1.5rem; border-bottom: 1px solid #ddd; }
nav.top a { text-decoration: none; color: #444; }
nav.top a.router-link-active { font-weight: bold; color: #000; }
</style>
