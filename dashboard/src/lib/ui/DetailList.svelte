<script lang="ts">
	import type { Snippet } from 'svelte';

	let { busy = false, children }: { busy?: boolean; children: Snippet } = $props();
</script>

<!-- Holds DetailItem children. -->
<dl class="my-5 rounded-lg bg-background px-4 py-1 text-[13px] first:mt-0" aria-busy={busy}>
	{@render children()}
</dl>
