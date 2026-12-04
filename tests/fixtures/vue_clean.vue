<template>
  <div>
    <pre>eval(location.search)</pre>
    <p>{{ greeting }}</p>
  </div>
</template>

<script>
const greeting = "Hello";
console.log(greeting);
eval("1+1"); // safe: literal argument
</script>

<style>
div { color: green; }
</style>
