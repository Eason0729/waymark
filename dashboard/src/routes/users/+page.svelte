<script lang="ts">
	import { onMount } from 'svelte';
	import { api, csrf, result, type User } from '#lib/api.js';
	import { accountError } from '#lib/accounts.js';
	import { currentUser } from '#lib/session.svelte.js';
	import AccountForm from '#lib/AccountForm.svelte';
	let items = $state<User[]>([]);
	let next = $state<string | null | undefined>();
	let loading = $state(true);
	let allowed = $state(false);
	let error = $state('');
	let name = $state('');
	let password = $state('');
	let admin = $state(false);
	async function load(more = false) {
		loading = true;
		error = '';
		try {
			allowed = (await currentUser()).admin;
			if (!allowed) return;
			const value = result(
				await api.GET('/web/users', {
					params: { query: { page_size: 25, ...(more && next ? { page_token: next } : {}) } }
				})
			);
			items = more ? [...items, ...value.items] : value.items;
			next = value.next_page_token;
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

<svelte:head><title>Users · Waymark</title></svelte:head>
<section class="workspace">
	<div class="page-heading">
		<div>
			<p class="eyebrow">DASHBOARD</p>
			<h1>Users</h1>
			<p class="muted">Enroll users and manage their access.</p>
		</div>
		<button class="secondary" disabled={loading} onclick={() => load()}>Refresh</button>
	</div>
	{#if error}<div class="banner error" role="alert">{error}</div>{/if}
	{#if loading && !items.length}<p class="muted" role="status">Loading users…</p>
	{:else if !allowed && !error}<div class="panel empty">
			<h2>Administrator access required</h2>
			<p class="muted">Sign in with an administrator account to manage users.</p>
			<a class="button secondary" href="/account">Account security</a>
		</div>
	{:else if allowed}<div class="settings-stack">
			<div class="panel" aria-busy={loading}>
				<div class="panel-heading">
					<h2>Accounts</h2>
					<span class="count">{items.length}{next ? '+' : ''}</span>
				</div>
				<div class="table-scroll">
					<table class="users-table">
						<thead
							><tr
								><th>Name</th><th>Access</th><th>Status</th><th
									><span class="sr-only">Details</span></th
								></tr
							></thead
						>
						<tbody
							>{#each items as user (user.id)}<tr
									><td
										><a class="item-name" href={`/users/${encodeURIComponent(user.id)}`}
											>{user.name}</a
										></td
									><td>{user.admin ? 'Administrator' : 'User'}</td><td
										><span class="status" class:positive={!user.disabled}
											>{user.disabled ? 'Disabled' : 'Enabled'}</span
										></td
									><td
										><a
											class="row-link"
											href={`/users/${encodeURIComponent(user.id)}`}
											aria-label={`Manage ${user.name}`}>↗</a
										></td
									></tr
								>{/each}</tbody
						>
					</table>
				</div>
				{#if next}<div class="panel-bottom">
						<button class="secondary" disabled={loading} onclick={() => load(true)}
							>Load more</button
						>
					</div>{/if}
			</div>
			<AccountForm
				id="enroll-user"
				title="Enroll user"
				description="Provide this account’s credentials to its user."
				label="Enroll user"
				success="User enrolled."
				submit={async (input) => {
					result(
						await api.POST('/web/users', {
							params: { header: csrf },
							body: { request_id: input.request_id, name, password, admin }
						})
					);
					name = '';
					password = '';
					admin = false;
					await load();
				}}
			>
				<label for="user-name">Account name</label><input
					id="user-name"
					name="username"
					bind:value={name}
					autocomplete="off"
					required
				/>
				<label for="user-password">Initial password</label><input
					id="user-password"
					name="password"
					type="password"
					bind:value={password}
					autocomplete="new-password"
					required
				/>
				<label class="checkbox"
					><input type="checkbox" name="admin" bind:checked={admin} />Administrator</label
				>
			</AccountForm>
		</div>{/if}
</section>
