<script lang="ts">
	import { fieldWarningClass, inputClass, labelClass } from '#lib/ui/styles.js';

	let {
		id,
		label = 'New password',
		name = 'new-password',
		value = $bindable('')
	}: { id: string; label?: string; name?: string; value?: string } = $props();
	const short = $derived(value.length > 0 && [...value].length < 12);
</script>

<label for={id} class={labelClass}>{label}</label>
<input
	{id}
	{name}
	type="password"
	class={inputClass}
	bind:value
	autocomplete="new-password"
	required
/>
{#if short}
	<p class={fieldWarningClass}>Shorter than 12 characters.</p>
{/if}
