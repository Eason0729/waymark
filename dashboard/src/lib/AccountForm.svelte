<script lang="ts">
	import type { Snippet } from 'svelte';
	import type { Proof } from './api';
	import { Action } from './action.svelte';
	import BusyButton from './BusyButton.svelte';
	import ErrorMessage from './ErrorMessage.svelte';
	import VerificationCodeField from './VerificationCodeField.svelte';

	let {
		id,
		title,
		description,
		label,
		requiresProof = false,
		totpEnabled = false,
		success = 'Change saved.',
		embedded = false,
		submit,
		children
	}: {
		id: string;
		title: string;
		description?: string;
		label: string;
		requiresProof?: boolean;
		totpEnabled?: boolean;
		success?: string;
		/** Inside a dialog that already shows `title`: no card or heading of its own. */
		embedded?: boolean;
		submit: (input: { proof?: Proof }) => Promise<void>;
		children?: Snippet;
	} = $props();
	let password = $state('');
	let code = $state('');
	let recovery = $state(false);
	let saved = $state(false);
	const titleId = $derived(`${id}-title`);
	const formClass = $derived(embedded ? 'embedded' : 'panel settings-card');
	// A dialog names the form by its own heading.
	const naming = $derived(embedded ? { 'aria-label': title } : { 'aria-labelledby': titleId });
	const proofMethod = $derived(recovery ? 'recovery_code' : 'totp');
	// Credentials stay only in memory.
	function authenticationProof(): Proof | undefined {
		if (!requiresProof) return;
		if (!totpEnabled) return { password };
		if (recovery) return { password, recovery_code: code.trim() };
		return { password, totp: code.trim() };
	}
	const save = new Action(async () => {
		const proof = authenticationProof();
		saved = false;
		await submit(proof ? { proof } : {});
		password = '';
		code = '';
		saved = true;
	});
</script>

<form
	class={formClass}
	{...naming}
	onsubmit={(event) => {
		event.preventDefault();
		void save.run();
	}}
>
	{#if !embedded}<h2 id={titleId}>{title}</h2>{/if}
	{#if description}<p class="muted">{description}</p>{/if}
	<fieldset disabled={save.busy}>
		{@render children?.()}
		{#if requiresProof}
			<label for={`${id}-password`}>Your current password</label>
			<input
				id={`${id}-password`}
				name="proof-password"
				type="password"
				autocomplete="current-password"
				bind:value={password}
				required
			/>
			{#if totpEnabled}
				<VerificationCodeField
					id={`${id}-code`}
					name="proof-code"
					label="Your verification code"
					recoveryLabel="Your recovery code"
					bind:code
					bind:recovery
				/>
				<input type="hidden" name="proof-method" value={proofMethod} />
			{/if}
		{/if}
		<ErrorMessage error={save.error} />
		{#if saved && success}<p class="success" role="status">{success}</p>{/if}
		<div class="actions">
			<BusyButton class="primary" type="submit" busy={save.busy} {label} busyLabel="Saving…" />
		</div>
	</fieldset>
</form>

<style>
	fieldset {
		padding: 0;
		margin: 0;
		border: 0;
		min-width: 0;
	}
	.embedded fieldset > :global(:first-child) {
		margin-top: 0;
	}
	.success {
		color: var(--success);
		font-size: 13px;
		line-height: 1.6;
	}
</style>
