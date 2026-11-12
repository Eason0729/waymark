<script lang="ts">
	import type { Snippet } from 'svelte';

	let { busy = false, children }: { busy?: boolean; children: Snippet } = $props();
</script>

<!-- Holds DetailItem children. -->
<dl aria-busy={busy}>{@render children()}</dl>

<style>
	dl {
		margin: 20px 0;
		background: var(--background);
		padding: 4px 16px;
		border-radius: 8px;
		font-size: 13px;
	}
	dl:first-child {
		margin-top: 0;
	}
</style>
