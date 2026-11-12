<script lang="ts">
	import type { Snippet } from 'svelte';

	let {
		label,
		mono = false,
		children
	}: { label: string; mono?: boolean; children: Snippet } = $props();
</script>

<div>
	<dt>{label}</dt>
	<dd class:mono>{@render children()}</dd>
</div>

<style>
	div {
		display: flex;
		gap: 24px;
		justify-content: space-between;
		align-items: baseline;
		padding: 12px 0;
		border-bottom: 1px solid var(--border);
	}
	div:last-child {
		border: 0;
	}
	dt {
		color: var(--muted-foreground);
		flex: none;
	}
	dd {
		margin: 0;
		text-align: right;
		overflow-wrap: anywhere;
	}
	@media (max-width: 760px) {
		div {
			gap: 12px;
		}
		.mono {
			max-width: 180px;
			font-size: 11px;
		}
	}
</style>
