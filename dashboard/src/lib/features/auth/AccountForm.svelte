<script lang="ts">
	import type { Snippet } from 'svelte';
	import { createMutation } from '@tanstack/svelte-query';
	import type { Proof } from '#lib/api/client.js';
	import { errorMessage } from '#lib/api/errors.js';
	import Button from '#lib/ui/Button.svelte';
	import ErrorMessage from '#lib/ui/ErrorMessage.svelte';
	import {
		actionsClass,
		heading2Class,
		inputClass,
		labelClass,
		mutedClass,
		settingsCardClass
	} from '#lib/ui/styles.js';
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
	// A dialog names the form by its own heading.
	const naming = $derived(embedded ? { 'aria-label': title } : { 'aria-labelledby': titleId });

	// Credentials stay only in memory.
	function authenticationProof(): Proof | undefined {
		if (!requiresProof) return;
		if (!totpEnabled) return { password };
		if (recovery) return { password, recovery_code: code.trim() };
		return { password, totp: code.trim() };
	}

	const save = createMutation(() => ({
		mutationFn: async () => {
			const proof = authenticationProof();
			saved = false;
			await submit(proof ? { proof } : {});
		},
		onSuccess: () => {
			password = '';
			code = '';
			saved = true;
		}
	}));
</script>

<form
	class={embedded ? undefined : settingsCardClass}
	{...naming}
	onsubmit={(event) => {
		event.preventDefault();
		if (!save.isPending) save.mutate();
	}}
>
	{#if !embedded}
		<h2 id={titleId} class={heading2Class}>{title}</h2>
	{/if}
	{#if description}
		<p class={mutedClass}>{description}</p>
	{/if}
	<fieldset
		class={['m-0 min-w-0 border-0 p-0', embedded && '[&>:first-child]:mt-0']}
		disabled={save.isPending}
	>
		{@render children?.()}
		{#if requiresProof}
			<label for={`${id}-password`} class={labelClass}>Your current password</label>
			<input
				id={`${id}-password`}
				name="proof-password"
				type="password"
				class={inputClass}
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
			{/if}
		{/if}
		<ErrorMessage error={errorMessage(save.error)} />
		{#if saved && success}
			<p class="mt-3 text-[13px] leading-[1.6] text-success" role="status">{success}</p>
		{/if}
		<div class={actionsClass}>
			<Button variant="primary" type="submit" busy={save.isPending} busyLabel="Saving…">
				{label}
			</Button>
		</div>
	</fieldset>
</form>
