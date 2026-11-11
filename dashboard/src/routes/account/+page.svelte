<script lang="ts">
	import { onMount } from 'svelte';
	import { api, csrf, result, type AccountSecurity } from '#lib/api.js';
	import { accountError } from '#lib/accounts.js';
	import { currentUser } from '#lib/session.svelte.js';
	import AccountForm from '#lib/AccountForm.svelte';
	import TotpSettings from '#lib/TotpSettings.svelte';
	import SessionList from '#lib/SessionList.svelte';
	let security = $state<AccountSecurity | null>(null);
	let name = $state('');
	let loading = $state(true);
	let error = $state('');
	let password = $state('');
	let credentialVersion = $state(0);
	async function load() {
		loading = true;
		error = '';
		try {
			name = (await currentUser()).name;
			security = result(await api.GET('/web/me/security'));
		} catch (e) {
			error = await accountError(e);
		} finally {
			loading = false;
		}
	}
	onMount(() => {
		void load();
	});
</script>

<svelte:head><title>Account security · Waymark</title></svelte:head>
<section class="workspace detail-page">
	<div class="page-heading">
		<div>
			<p class="eyebrow">YOUR ACCOUNT</p>
			<h1>Account security</h1>
			<p class="muted">{name}</p>
		</div>
	</div>
	{#if error}<div class="banner error" role="alert">
			{error}<button class="quiet" onclick={load}>Try again</button>
		</div>{/if}
	{#if loading}<p class="muted" role="status">Loading account…</p>
	{:else if security}<div class="settings-stack">
			<AccountForm
				id="password"
				title="Password"
				description="Choose a new password for your account."
				label="Change password"
				requiresProof
				totpEnabled={security.totp_enabled}
				success="Password changed. Existing sessions remain signed in."
				submit={async (input) => {
					result(
						await api.POST('/web/me/password', {
							params: { header: csrf },
							body: { ...input, new_password: password }
						})
					);
					password = '';
					credentialVersion += 1;
				}}
			>
				<label for="new-password">New password</label><input
					id="new-password"
					name="new-password"
					type="password"
					bind:value={password}
					autocomplete="new-password"
					required
				/>
			</AccountForm>
			{#key credentialVersion}<TotpSettings bind:security />{/key}
			<SessionList />
		</div>{/if}
</section>
