<script lang="ts">
	import type { Snippet } from 'svelte';
	import type { Proof } from './api';
	import { accountError } from './accounts';

	let {
		id,
		title,
		description,
		label,
		requiresProof = false,
		totpEnabled = false,
		success = 'Change saved.',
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
		submit: (input: { request_id: string; proof?: Proof }) => Promise<void>;
		children?: Snippet;
	} = $props();
	let password = $state('');
	let code = $state('');
	let recovery = $state(false);
	let busy = $state(false);
	let error = $state('');
	let saved = $state(false);
	let attempt: { fields: string; request_id: string } | undefined;
	// Identical retries keep their idempotency key; credentials stay only in memory.
	function requestId(form: HTMLFormElement): string {
		const fields = JSON.stringify([...new FormData(form)]);
		if (attempt?.fields !== fields) attempt = { fields, request_id: crypto.randomUUID() };
		return attempt.request_id;
	}
	function authenticationProof(): Proof | undefined {
		if (!requiresProof) return;
		if (!totpEnabled) return { password };
		return recovery ? { password, recovery_code: code.trim() } : { password, totp: code.trim() };
	}
	async function save(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		const request_id = requestId(event.currentTarget as HTMLFormElement);
		const proof = authenticationProof();
		busy = true;
		error = '';
		saved = false;
		try {
			await submit({ request_id, ...(proof ? { proof } : {}) });
			password = '';
			code = '';
			attempt = undefined;
			saved = true;
		} catch (e) {
			error = await accountError(e);
		} finally {
			busy = false;
		}
	}
</script>

<form class="panel settings-card" aria-labelledby={`${id}-title`} onsubmit={save}>
	<h2 id={`${id}-title`}>{title}</h2>
	{#if description}<p class="muted">{description}</p>{/if}
	<fieldset disabled={busy}>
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
				<label for={`${id}-code`}
					>{recovery ? 'Your recovery code' : 'Your verification code'}</label
				>
				<input
					id={`${id}-code`}
					name="proof-code"
					autocomplete="one-time-code"
					inputmode={recovery ? 'text' : 'numeric'}
					bind:value={code}
					required
				/>
				<input type="hidden" name="proof-method" value={recovery ? 'recovery_code' : 'totp'} />
				<button
					class="quiet"
					type="button"
					onclick={() => {
						recovery = !recovery;
						code = '';
					}}
				>
					{recovery ? 'Use authenticator app' : 'Use a recovery code'}
				</button>
			{/if}
		{/if}
		{#if error}<p class="form-error" role="alert">{error}</p>{/if}
		{#if saved && success}<p class="success-message" role="status">{success}</p>{/if}
		<div class="actions">
			<button class="primary" type="submit">{busy ? 'Saving…' : label}</button>
		</div>
	</fieldset>
</form>
