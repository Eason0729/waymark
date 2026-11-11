<script lang="ts">
	import {
		api,
		csrf,
		date,
		result,
		type AccountSecurity,
		type RecoveryCodes,
		type TotpEnrollment
	} from './api';
	import { accountError } from './accounts';
	import AccountForm from './AccountForm.svelte';
	let { security = $bindable() }: { security: AccountSecurity } = $props();
	let enrollment = $state<TotpEnrollment | null>(null);
	let issued = $state<RecoveryCodes | null>(null);
	let code = $state('');
	let error = $state('');
	let cancelling = $state(false);
	async function cancel() {
		if (!enrollment) return;
		cancelling = true;
		error = '';
		try {
			result(
				await api.DELETE('/web/me/totp/{enrollment_id}', {
					params: { path: { enrollment_id: enrollment.id }, header: csrf }
				})
			);
			enrollment = null;
			code = '';
		} catch (e) {
			error = await accountError(e);
		} finally {
			cancelling = false;
		}
	}
</script>

{#if issued}
	<section class="panel settings-card" aria-labelledby="recovery-title">
		<h2 id="recovery-title">Save your recovery codes</h2>
		<p class="muted">
			Keep these somewhere safe. Each code can be used once. They will be hidden when you leave this
			page.
		</p>
		<ul class="recovery-codes">
			{#each issued.codes as item}<li>
					<code>{item.used ? 'Already used' : item.code}</code>
				</li>{/each}
		</ul>
		<button class="secondary" onclick={() => (issued = null)}>I saved my codes</button>
	</section>
{/if}
{#if !security.totp_enabled}
	{#if enrollment}
		<section class="panel settings-card" aria-labelledby="setup-title">
			<h2 id="setup-title">Connect your authenticator</h2>
			<p class="muted">
				Add this setup key to your authenticator app, then enter its verification code below.
			</p>
			<p class="setup-key"><code data-testid="totp-secret">{enrollment.secret}</code></p>
			<a class="button secondary" href={enrollment.uri}>Open in authenticator</a>
			<p class="field-hint">Setup expires {date(enrollment.expires_at)}.</p>
			{#if error}<p class="form-error" role="alert">{error}</p>{/if}
			<button class="quiet" disabled={cancelling} onclick={cancel}
				>{cancelling ? 'Cancelling…' : 'Cancel setup'}</button
			>
		</section>
		<AccountForm
			id="confirm-totp"
			title="Confirm authenticator"
			label="Confirm authenticator"
			requiresProof
			success=""
			submit={async (input) => {
				if (!enrollment) return;
				issued = result(
					await api.POST('/web/me/totp/{enrollment_id}/confirm', {
						params: { path: { enrollment_id: enrollment.id }, header: csrf },
						body: { ...input, totp: code.trim() }
					})
				);
				security = issued.security;
				enrollment = null;
				code = '';
			}}
		>
			<label for="new-totp-code">New authenticator code</label>
			<input
				id="new-totp-code"
				name="totp"
				bind:value={code}
				autocomplete="one-time-code"
				inputmode="numeric"
				required
			/>
		</AccountForm>
	{:else}
		<AccountForm
			id="enroll-totp"
			title="Authenticator"
			description="Use an authenticator app as a second factor when signing in."
			label="Set up authenticator"
			requiresProof
			success=""
			submit={async (input) => {
				enrollment = result(
					await api.POST('/web/me/totp/enroll', { params: { header: csrf }, body: input })
				);
			}}
		/>
	{/if}
{:else}
	<AccountForm
		id="disable-totp"
		title="Authenticator"
		description="Your authenticator is enabled. Disabling it also removes your recovery codes."
		label="Disable authenticator"
		requiresProof
		totpEnabled={security.totp_enabled}
		submit={async (input) => {
			result(await api.POST('/web/me/totp/disable', { params: { header: csrf }, body: input }));
			security = { totp_enabled: false, recovery_codes_remaining: 0 };
			issued = null;
		}}
	/>
	{#if !issued}
		<AccountForm
			id="replace-codes"
			title="Recovery codes"
			description={`${security.recovery_codes_remaining} unused codes remaining. Replacing them invalidates all previous codes.`}
			label="Replace recovery codes"
			requiresProof
			totpEnabled={security.totp_enabled}
			success=""
			submit={async (input) => {
				issued = result(
					await api.POST('/web/me/recovery-codes', { params: { header: csrf }, body: input })
				);
				security = issued.security;
			}}
		/>
	{/if}
{/if}
