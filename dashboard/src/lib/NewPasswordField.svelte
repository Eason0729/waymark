<script lang="ts">
	let {
		id,
		label = 'New password',
		name = 'new-password',
		value = $bindable('')
	}: { id: string; label?: string; name?: string; value?: string } = $props();
	const short = $derived(value.length > 0 && [...value].length < 12);
</script>

<label for={id}>{label}</label>
<input {id} {name} type="password" bind:value autocomplete="new-password" required />
{#if short}<p class="field-hint warning">Shorter than 12 characters.</p>{/if}
