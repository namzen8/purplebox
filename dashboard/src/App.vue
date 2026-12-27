<script setup lang="ts">
import { ref } from "vue";

const title = ref("purplebox");
</script>

<template>
  <main>
    <h1>{{ title }}</h1>
    <p>Live view and replay load here (M9.2+).</p>
  </main>
</template>

<style>
body { font-family: system-ui, sans-serif; margin: 0; }
main { padding: 2rem; }
</style>
