<script lang="ts">
	import { renderSVG } from 'uqr';
	import {
		api,
		csrf,
		result,
		type AccountSecurity,
		type Proof,
		type RecoveryCodes,
		type TotpEnrollment
	} from './api';
	import { Action } from './action.svelte';
	import { date } from './format';
	import AccountForm from './AccountForm.svelte';
	import BusyButton from './BusyButton.svelte';
	import ErrorMessage from './ErrorMessage.svelte';
	import RecoveryCodeList from './RecoveryCodeList.svelte';

	let { security = $bindable() }: { security: AccountSecurity } = $props();
	let enrollment = $state<TotpEnrollment | null>(null);
	let issued = $state<RecoveryCodes | null>(null);
	let code = $state('');
	let digits = $state(6);
	const recoveryCodesRemaining = $derived(`${security.recovery_codes_remaining} remaining`);
	const cancel = new Action(async () => {
		if (!enrollment) return;
		result(
			await api.DELETE('/web/me/totp/{enrollment_id}', {
				params: { path: { enrollment_id: enrollment.id }, header: csrf }
			})
		);
		enrollment = null;
		code = '';
	});
	async function enroll(input: { proof?: Proof }) {
		enrollment = result(
			await api.POST('/web/me/totp/enroll', {
				params: { header: csrf },
				body: { ...input, digits }
			})
		);
	}
	async function confirm() {
		if (!enrollment) return;
		issued = result(
			await api.POST('/web/me/totp/{enrollment_id}/confirm', {
				params: { path: { enrollment_id: enrollment.id }, header: csrf },
				body: { totp: code.trim() }
			})
		);
		security = issued.security;
		enrollment = null;
		code = '';
	}
	async function disable(input: { proof?: Proof }) {
		result(await api.POST('/web/me/totp/disable', { params: { header: csrf }, body: input }));
		security = { totp_enabled: false, recovery_codes_remaining: 0 };
		issued = null;
	}
	async function replaceRecoveryCodes(input: { proof?: Proof }) {
		issued = result(
			await api.POST('/web/me/recovery-codes', { params: { header: csrf }, body: input })
		);
		security = issued.security;
	}
</script>

<div class="column">
	{#if issued}<RecoveryCodeList codes={issued.codes} onsaved={() => (issued = null)} />{/if}
	{#if security.totp_enabled}
		<AccountForm
			id="disable-totp"
			title="Authenticator"
			description="Enabled"
			label="Disable authenticator"
			requiresProof
			totpEnabled
			submit={disable}
		/>
		{#if !issued}
			<AccountForm
				id="replace-codes"
				title="Recovery codes"
				description={recoveryCodesRemaining}
				label="Replace recovery codes"
				requiresProof
				totpEnabled
				success=""
				submit={replaceRecoveryCodes}
			/>
		{/if}
	{:else if enrollment}
		<AccountForm
			id="confirm-totp"
			title="Confirm authenticator"
			label="Confirm authenticator"
			success=""
			submit={confirm}
		>
			<div class="qr" role="img" aria-label="Authenticator QR code">
				{@html renderSVG(enrollment.uri, { border: 2 })}
			</div>
			<p class="setup-key"><code data-testid="totp-secret">{enrollment.secret}</code></p>
			<div class="form-links">
				<a class="button secondary small" href={enrollment.uri}>Open in authenticator</a>
				<BusyButton
					class="quiet"
					type="button"
					busy={cancel.busy}
					label="Cancel setup"
					busyLabel="Cancelling…"
					onclick={() => cancel.run()}
				/>
			</div>
			<p class="field-hint">Expires {date(enrollment.expires_at)}</p>
			<ErrorMessage error={cancel.error} />
			<label for="new-totp-code">New authenticator code</label>
			<input
				id="new-totp-code"
				name="totp"
				bind:value={code}
				autocomplete="one-time-code"
				inputmode="numeric"
				maxlength={digits}
				required
			/>
		</AccountForm>
	{:else}
		<AccountForm
			id="enroll-totp"
			title="Authenticator"
			label="Set up authenticator"
			requiresProof
			success=""
			submit={enroll}
		>
			<fieldset class="choice">
				<legend>Code length</legend>
				<div class="segmented">
					{#each [6, 8] as option (option)}<label
							><input type="radio" name="digits" value={option} bind:group={digits} />{option} digits</label
						>{/each}
				</div>
			</fieldset>
		</AccountForm>
	{/if}
</div>

<style>
	/* Cards stacked in one grid cell. */
	.column {
		display: grid;
		gap: 16px;
		align-content: start;
	}
	.qr {
		width: 200px;
		margin: 8px auto 16px;
		padding: 8px;
		border-radius: 12px;
		/* Scanners need dark modules on a light background in either theme. */
		background: #ffffff;
		color: #000000;
	}
	.qr :global(svg) {
		display: block;
		width: 100%;
		height: auto;
	}
	.setup-key {
		overflow-wrap: anywhere;
	}
	.choice {
		margin: 16px 0 0;
		padding: 0;
		border: 0;
	}
	legend {
		padding: 0;
		margin-bottom: 6px;
		font-size: 13px;
		font-weight: 500;
	}
	.segmented {
		display: inline-flex;
		gap: 4px;
		padding: 4px;
		border: 1px solid var(--border);
		border-radius: 10px;
	}
	.segmented label {
		margin: 0;
		padding: 6px 14px;
		border-radius: 7px;
		font-weight: 500;
		color: var(--muted-foreground);
		cursor: pointer;
	}
	.segmented label:has(input:checked) {
		background: var(--primary-soft);
		color: var(--primary);
	}
	.segmented label:has(input:focus-visible) {
		box-shadow: 0 0 0 4px var(--ring);
	}
	.segmented input {
		position: absolute;
		opacity: 0;
		width: 1px;
		min-height: 0;
	}
</style>
