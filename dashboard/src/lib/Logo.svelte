<script lang="ts">
	let { size = 24 }: { size?: number } = $props();
</script>

<!-- The same mark as static/favicon.svg, coloured by the theme. -->
<svg class="logo" width={size} height={size} viewBox="0 0 64 64" aria-hidden="true">
	<path
		fill="var(--foreground)"
		d="M5 25 Q3 25 4 28 L16 49 Q18 52 20 49 L31 29 Q32 27 30 28 L22 37 Q20 39 18 36 L13 27 Q12 25 10 25 Z M59 25 Q61 25 60 28 L48 49 Q46 52 44 49 L33 29 Q32 27 34 28 L42 37 Q44 39 46 36 L51 27 Q52 25 54 25 Z"
	/>
	<path
		fill="var(--primary)"
		d="M32 10 Q33 10 34 11 L39 16 Q40 17 39 18 L34 23 Q32 25 30 23 L25 18 Q24 17 25 16 L30 11 Q31 10 32 10 Z M31 31 Q32 29 33 31 L40 50 Q41 52 39 52 H25 Q23 52 24 50 Z"
	/>
</svg>

<style>
	.logo {
		flex: none;
	}
</style>
