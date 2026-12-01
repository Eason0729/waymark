<script lang="ts">
	import Button from '#lib/ui/Button.svelte';
	import { inputClass, labelClass } from '#lib/ui/styles.js';

	let {
		id,
		name,
		label = 'Verification code',
		recoveryLabel = 'Recovery code',
		allowRecovery = true,
		disabled = false,
		code = $bindable(''),
		recovery = $bindable(false),
		onswitch
	}: {
		id: string;
		name: string;
		label?: string;
		recoveryLabel?: string;
		/** Offers a recovery code instead of an authenticator code. */
		allowRecovery?: boolean;
		disabled?: boolean;
		code?: string;
		/** The field takes a recovery code. */
		recovery?: boolean;
		/** Called after switching between authenticator and recovery codes. */
		onswitch?: () => void;
	} = $props();
	const fieldLabel = $derived(recovery ? recoveryLabel : label);
	const inputMode = $derived(recovery ? 'text' : 'numeric');
	const switchLabel = $derived(recovery ? 'Use authenticator app' : 'Use a recovery code');
	function switchMethod() {
		recovery = !recovery;
		code = '';
		onswitch?.();
	}
</script>

<label for={id} class={labelClass}>{fieldLabel}</label>
<input
	{id}
	{name}
	class={inputClass}
	bind:value={code}
	autocomplete="one-time-code"
	inputmode={inputMode}
	required
	{disabled}
/>
{#if allowRecovery}
	<Button variant="subtle" class="mt-2" {disabled} onclick={switchMethod}>
		{switchLabel}
	</Button>
{/if}
