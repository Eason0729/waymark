<script lang="ts">
	import { onMount } from 'svelte';
	import { api, csrf, result, type Proof } from '#lib/api.js';
	import { Loaded } from '#lib/loaded.svelte.js';
	import { currentUser, session } from '#lib/session.svelte.js';
	import AccountForm from '#lib/AccountForm.svelte';
	import ApprovalsCard from '#lib/cards/ApprovalsCard.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import NewPasswordField from '#lib/NewPasswordField.svelte';
	import SessionList from '#lib/SessionList.svelte';
	import TotpSettings from '#lib/TotpSettings.svelte';

	let password = $state('');
	// A changed password restarts the authenticator forms.
	let credentialVersion = $state(0);
	const security = new Loaded(async () => {
		await currentUser();
		return result(await api.GET('/web/me/security'));
	});
	async function changePassword(input: { proof?: Proof }) {
		result(
			await api.POST('/web/me/password', {
				params: { header: csrf },
				body: { ...input, new_password: password }
			})
		);
		password = '';
		credentialVersion += 1;
	}
	onMount(() => {
		void security.load();
	});
</script>

<svelte:head><title>Account · Waymark</title></svelte:head>
<section class="workspace">
	<h1>Account</h1>
	<ErrorMessage error={security.error} variant="banner"
		><button class="quiet" onclick={security.load}>Try again</button></ErrorMessage
	>
	{#if security.value}<div class="fill">
			<div class="settings-stack">
				<AccountForm
					id="password"
					title="Password"
					label="Change password"
					requiresProof
					totpEnabled={security.value.totp_enabled}
					success="Password changed."
					submit={changePassword}
				>
					<NewPasswordField id="new-password" bind:value={password} />
				</AccountForm>
				{#key credentialVersion}<TotpSettings bind:security={security.value} />{/key}
			</div>
			{#if session.user && !session.user.admin}<ApprovalsCard />{/if}
			<SessionList />
		</div>
	{:else if !security.error}<p class="loading">Loading…</p>{/if}
</section>

<style>
	h1 {
		margin-bottom: 24px;
		overflow-wrap: anywhere;
	}
	/* Fills the rest of the page; the last child takes the remaining height. */
	.fill {
		flex: 1;
		display: flex;
		flex-direction: column;
		gap: 16px;
	}
	.fill > :global(:last-child) {
		flex: 1;
	}
</style>
