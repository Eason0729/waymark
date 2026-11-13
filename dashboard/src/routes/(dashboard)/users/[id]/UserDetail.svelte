<script lang="ts">
	import { goto } from '$app/navigation';
	import { api, csrf, result, type AccountSecurity, type Proof, type User } from '#lib/api.js';
	import { Action } from '#lib/action.svelte.js';
	import { currentUser, session } from '#lib/session.svelte.js';
	import { closeDetail, dashboardLists } from '#lib/dashboard.svelte.js';
	import AccountForm from '#lib/AccountForm.svelte';
	import BusyButton from '#lib/BusyButton.svelte';
	import ConfirmDialog from '#lib/ConfirmDialog.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import NewPasswordField from '#lib/NewPasswordField.svelte';
	import SessionList from '#lib/SessionList.svelte';

	// The form state belongs to one user; the caller creates a new instance for another user.
	let {
		user,
		security,
		lastAdministrator = false,
		placeholder = false
	}: {
		user: User;
		security: AccountSecurity;
		/** The only enabled administrator: Core refuses to demote, disable or delete it. */
		lastAdministrator?: boolean;
		/** Placeholder values shown while the user loads; nothing is requested. */
		placeholder?: boolean;
	} = $props();
	// svelte-ignore state_referenced_locally
	const id = user.id;
	const self = session.user?.id === id;
	// svelte-ignore state_referenced_locally
	let admin = $state(user.admin);
	// svelte-ignore state_referenced_locally
	let disabled = $state(user.disabled);
	let password = $state('');
	let confirming = $state(false);
	const lastAdministratorHint = 'Keep at least one enabled administrator.';
	const users = () => dashboardLists(session.user!.id).users;

	async function saveAccess() {
		const saved = result(
			await api.PATCH('/web/users/{user_id}', {
				params: { path: { user_id: id }, header: csrf },
				body: { admin, disabled }
			})
		);
		users().items = users().items.map((item) => (item.id === id ? saved : item));
		if (self) {
			await currentUser();
			if (!saved.admin) await goto('/account');
		}
	}
	async function resetPassword(input: { proof?: Proof }) {
		result(
			await api.POST('/web/users/{user_id}/password', {
				params: { path: { user_id: id }, header: csrf },
				body: { ...input, password }
			})
		);
		password = '';
	}
	async function resetSecondFactor(input: { proof?: Proof }) {
		result(
			await api.POST('/web/users/{user_id}/mfa/reset', {
				params: { path: { user_id: id }, header: csrf },
				body: input
			})
		);
	}
	const remove = new Action(async () => {
		result(
			await api.DELETE('/web/users/{user_id}', { params: { path: { user_id: id }, header: csrf } })
		);
		if (self) {
			session.user = null;
			await goto('/login');
			return;
		}
		users().items = users().items.filter((item) => item.id !== id);
		await closeDetail();
	});
</script>

<ErrorMessage error={remove.error} variant="banner" />
<div class="settings-stack">
	<AccountForm id="access" title="Access" label="Save access" submit={saveAccess}>
		<label class="checkbox"
			><input
				type="checkbox"
				name="admin"
				bind:checked={admin}
				disabled={lastAdministrator}
			/>Administrator</label
		>
		<label class="checkbox"
			><input
				type="checkbox"
				name="disabled"
				bind:checked={disabled}
				disabled={lastAdministrator}
			/>Disabled</label
		>
		{#if lastAdministrator}<p class="field-hint">{lastAdministratorHint}</p>{/if}
	</AccountForm>
	{#if self}<div class="panel settings-card">
			<h2>Password and second factor</h2>
			<a class="button secondary" href="/account">Account</a>
		</div>
	{:else}
		<AccountForm
			id="reset-password"
			title="Reset password"
			label="Reset password"
			requiresProof
			totpEnabled={security.totp_enabled}
			success="Password reset."
			submit={resetPassword}
		>
			<NewPasswordField id="reset-password-new" bind:value={password} />
		</AccountForm>
		<AccountForm
			id="reset-mfa"
			title="Reset second factor"
			label="Reset second factor"
			requiresProof
			totpEnabled={security.totp_enabled}
			success="Second factor reset."
			submit={resetSecondFactor}
		/>
	{/if}
	<section class="panel settings-card">
		<h2>Delete user</h2>
		{#if lastAdministrator}<p class="field-hint">{lastAdministratorHint}</p>{/if}
		<div class="actions">
			<BusyButton
				class="danger"
				busy={remove.busy}
				disabled={lastAdministrator}
				label="Delete user"
				busyLabel="Deleting…"
				onclick={() => (confirming = true)}
			/>
		</div>
	</section>
	<SessionList userId={id} pending={placeholder} />
</div>
{#if confirming}<ConfirmDialog
		title="Delete user"
		label="Delete"
		danger
		onconfirm={() => remove.run()}
		onclose={() => (confirming = false)}
		>Delete {user.name}? Their sessions will be revoked. This cannot be undone.</ConfirmDialog
	>{/if}
