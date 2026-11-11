<script lang="ts">
	import { onMount } from 'svelte';
	import type { PageProps } from './$types';
	import { goto } from '$app/navigation';
	import { api, csrf, result, type AccountSecurity, type User } from '#lib/api.js';
	import { accountError } from '#lib/accounts.js';
	import { currentUser, session } from '#lib/session.svelte.js';
	import AccountForm from '#lib/AccountForm.svelte';
	import SessionList from '#lib/SessionList.svelte';
	let { params }: PageProps = $props();
	let user = $state<User | null>(null);
	let security = $state<AccountSecurity | null>(null);
	let self = $state(false);
	let allowed = $state(false);
	let loading = $state(true);
	let error = $state('');
	let admin = $state(false);
	let disabled = $state(false);
	let password = $state('');
	let deleting = $state(false);
	const id = $derived(params.id);
	async function load() {
		loading = true;
		error = '';
		try {
			const actor = await currentUser();
			allowed = actor.admin;
			if (!allowed) return;
			self = actor.id === id;
			user = result(await api.GET('/web/users/{user_id}', { params: { path: { user_id: id } } }));
			security = result(await api.GET('/web/me/security'));
			admin = user.admin;
			disabled = user.disabled;
		} catch (e) {
			error = await accountError(e);
		} finally {
			loading = false;
		}
	}
	async function remove() {
		if (
			!window.confirm(
				`Delete ${user?.name}? Their sessions will be revoked. This cannot be undone.`
			)
		)
			return;
		deleting = true;
		error = '';
		try {
			result(
				await api.DELETE('/web/users/{user_id}', {
					params: { path: { user_id: id }, header: csrf }
				})
			);
			if (self) session.user = null;
			await goto(self ? '/login' : '/users');
		} catch (e) {
			error = await accountError(e);
		} finally {
			deleting = false;
		}
	}
	onMount(() => {
		void load();
	});
</script>

<svelte:head><title>{user?.name ?? 'User'} · Waymark</title></svelte:head>
<section class="workspace detail-page">
	<a class="back-link" href="/users">← Users</a>
	<div class="page-heading">
		<div>
			<p class="eyebrow">ACCOUNT</p>
			<h1>{user?.name ?? 'User'}</h1>
			<p class="muted">Account names cannot be changed.</p>
		</div>
	</div>
	{#if error}<div class="banner error" role="alert">{error}</div>{/if}
	{#if loading}<p class="muted" role="status">Loading user…</p>
	{:else if !allowed && !error}<div class="panel empty">
			<h2>Administrator access required</h2>
			<a class="button secondary" href="/account">Account security</a>
		</div>
	{:else if user && security}<div class="settings-stack">
			<AccountForm
				id="access"
				title="Access"
				label="Save access"
				description="Disabling an account revokes its sessions."
				submit={async (input) => {
					user = result(
						await api.PATCH('/web/users/{user_id}', {
							params: { path: { user_id: id }, header: csrf },
							body: { request_id: input.request_id, admin, disabled }
						})
					);
					await currentUser();
					if (self && !user.admin) await goto('/account');
				}}
			>
				<label class="checkbox"
					><input type="checkbox" name="admin" bind:checked={admin} />Administrator</label
				>
				<label class="checkbox"
					><input type="checkbox" name="disabled" bind:checked={disabled} />Disabled</label
				>
			</AccountForm>
			{#if self}<div class="panel settings-card">
					<h2>Password and second factor</h2>
					<a class="button secondary" href="/account">Manage your account security</a>
				</div>
			{:else}
				<AccountForm
					id="reset-password"
					title="Reset password"
					description="Confirm with your own credentials, then give the new password to this user."
					label="Reset password"
					requiresProof
					totpEnabled={security.totp_enabled}
					success="Password reset."
					submit={async (input) => {
						result(
							await api.POST('/web/users/{user_id}/password', {
								params: { path: { user_id: id }, header: csrf },
								body: { ...input, password }
							})
						);
						password = '';
					}}
				>
					<label for="reset-password-new">New password</label><input
						id="reset-password-new"
						name="new-password"
						type="password"
						bind:value={password}
						autocomplete="new-password"
						required
					/>
				</AccountForm>
				<AccountForm
					id="reset-mfa"
					title="Reset second factor"
					description="Remove this user’s authenticator and recovery codes. Confirm with your own credentials."
					label="Reset second factor"
					requiresProof
					totpEnabled={security.totp_enabled}
					success="Second factor reset."
					submit={async (input) => {
						result(
							await api.POST('/web/users/{user_id}/mfa/reset', {
								params: { path: { user_id: id }, header: csrf },
								body: input
							})
						);
					}}
				/>
			{/if}
			<SessionList userId={id} />
			<section class="panel settings-card">
				<h2>Delete user</h2>
				<p class="muted">Permanently remove this account and revoke its sessions.</p>
				<div class="actions">
					<button class="danger" disabled={deleting} onclick={remove}
						>{deleting ? 'Deleting…' : 'Delete user'}</button
					>
				</div>
			</section>
		</div>{/if}
</section>
