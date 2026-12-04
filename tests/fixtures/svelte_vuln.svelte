<script>
const q = location.search; // tainted
eval(q); // EVAL001 (tainted var)
eval(location.search); // EVAL001 (direct source)
</script>

<h1>{title}</h1>
<p>eval(location.search)</p>
