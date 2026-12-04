<template>
  <div>
    <pre>eval(location.search)</pre>
    <p>{{ message }}</p>
  </div>
</template>

<script>
const q = location.search; // tainted
eval(q); // EVAL001 (tainted var)
eval(location.search); // EVAL001 (direct source)
</script>

<script setup lang="ts">
const term = location.hash;
eval(term); // EVAL001 (tainted var, second block, lang=ts)
</script>

<style>
.eval { color: red; }
</style>
