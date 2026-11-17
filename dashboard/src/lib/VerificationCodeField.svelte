<script lang="ts">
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

<label for={id}>{fieldLabel}</label>
<input
	{id}
	{name}
	bind:value={code}
	autocomplete="one-time-code"
	inputmode={inputMode}
	required
	{disabled}
/>
{#if allowRecovery}<button class="quiet" type="button" {disabled} onclick={switchMethod}
		>{switchLabel}</button
	>{/if}

<style>
	button {
		margin-top: 8px;
		background: var(--interactive-hover);
		color: var(--foreground);
	}
	button:not(:disabled):hover {
		opacity: 0.9;
	}
</style>
