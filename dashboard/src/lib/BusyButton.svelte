<script lang="ts">
	import type { HTMLButtonAttributes } from 'svelte/elements';

	let {
		busy,
		label,
		busyLabel,
		disabled,
		...attributes
	}: HTMLButtonAttributes & { busy: boolean; label: string; busyLabel: string } = $props();
	const text = $derived(busy ? busyLabel : label);
</script>

<button {...attributes} disabled={disabled || busy}>{text}</button>
