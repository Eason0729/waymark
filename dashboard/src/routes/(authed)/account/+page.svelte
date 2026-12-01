<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { api, csrf, result, type Proof } from '#lib/api/client.js';
	import { errorMessage } from '#lib/api/errors.js';
	import { meQuery, securityQuery } from '#lib/api/queries.js';
	import ApprovalsCard from '#lib/features/approvals/ApprovalsCard.svelte';
	import AccountForm from '#lib/features/auth/AccountForm.svelte';
	import NewPasswordField from '#lib/features/auth/NewPasswordField.svelte';
	import SessionList from '#lib/features/sessions/SessionList.svelte';
	import Button from '#lib/ui/Button.svelte';
	import ErrorMessage from '#lib/ui/ErrorMessage.svelte';
	import {
		heading1Class,
		loadingClass,
		settingsStackClass,
		workspaceClass
	} from '#lib/ui/styles.js';
	import TotpSettings from './TotpSettings.svelte';

	let password = $state('');
	// A changed password restarts the authenticator forms.
	let credentialVersion = $state(0);
	const me = createQuery(() => meQuery());
	const security = createQuery(() => securityQuery());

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
</script>

<svelte:head><title>Account · Waymark</title></svelte:head>
<section class={workspaceClass}>
	<h1 class="{heading1Class} mb-6 [overflow-wrap:anywhere]">Account</h1>
	<ErrorMessage error={errorMessage(security.error)} variant="banner">
		<Button variant="quiet" onclick={() => void security.refetch()}>Try again</Button>
	</ErrorMessage>
	{#if security.data}
		<div class="flex flex-1 flex-col gap-4 [&>:last-child]:flex-1">
			<div class={settingsStackClass}>
				<AccountForm
					id="password"
					title="Password"
					label="Change password"
					requiresProof
					totpEnabled={security.data.totp_enabled}
					success="Password changed."
					submit={changePassword}
				>
					<NewPasswordField id="new-password" bind:value={password} />
				</AccountForm>
				{#key credentialVersion}
					<TotpSettings security={security.data} />
				{/key}
			</div>
			{#if me.data && !me.data.admin}
				<ApprovalsCard />
			{/if}
			<SessionList />
		</div>
	{:else if !security.error}
		<p class={loadingClass}>Loading…</p>
	{/if}
</section>
