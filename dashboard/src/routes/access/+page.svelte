<script lang="ts">
	import { onMount } from 'svelte';
	import { api, csrf, date, result, type OAuthApproval } from '#lib/api.js';
	import { accountError } from '#lib/accounts.js';
	import { currentUser, session } from '#lib/session.svelte.js';
	let items = $state<OAuthApproval[]>([]);
	let next = $state<string | null | undefined>();
	let loading = $state(true);
	let busy = $state<string | null>(null);
	let error = $state('');
	async function load(more = false) {
		loading = true;
		error = '';
		try {
			const data = result(
				await api.GET('/web/oauth/approvals', {
					params: {
						query: {
							page_size: 25,
							...(more && next ? { page_token: next } : {})
						}
					}
				})
			);
			items = more ? [...items, ...data.items] : data.items;
			next = data.next_page_token;
		} catch (e) {
			error = await accountError(e);
		} finally {
			loading = false;
		}
	}
	onMount(() => {
		void (async () => {
			try {
				await currentUser();
				await load();
			} catch (e) {
				error = await accountError(e);
				loading = false;
			}
		})();
	});
	async function revoke(id: string) {
		busy = id;
		error = '';
		try {
			result(
				await api.DELETE('/web/oauth/approvals/{id}', { params: { path: { id }, header: csrf } })
			);
			items = items.map((item) => (item.id === id ? { ...item, revoked: true } : item));
		} catch (e) {
			error = await accountError(e);
		} finally {
			busy = null;
		}
	}
</script>

<svelte:head><title>MCP access · Waymark</title></svelte:head>
<section class="workspace">
	<div class="page-heading">
		<div>
			<p class="eyebrow">DASHBOARD</p>
			<h1>MCP access</h1>
			<p class="muted">
				{session.user?.admin
					? 'User approvals for OAuth clients.'
					: 'Your approvals for OAuth clients.'}
			</p>
		</div>
		<button class="secondary" disabled={loading} onclick={() => load()}>Refresh</button>
	</div>
	{#if error}<div class="banner error" role="alert">{error}</div>{/if}
	<div class="panel" aria-busy={loading}>
		<div class="panel-heading">
			<h2>OAuth approvals</h2>
			<span class="count">{items.length}{next ? '+' : ''}</span>
		</div>
		{#if loading && !items.length}<div class="empty" role="status">Loading approvals…</div>
		{:else if !items.length && !error}<div class="empty">
				<h2>No approvals yet</h2>
				<p class="muted">Approvals appear when you connect an OAuth client to a service.</p>
			</div>
		{:else}
			{#each items as item (item.id)}
				<article class="oauth-approval">
					<div class="panel-heading">
						<h3>{item.client_name}</h3>
						<span class="status" class:positive={!item.revoked}
							>{item.revoked ? 'Revoked' : 'Approved'}</span
						>
					</div>
					<dl class="request-details">
						<div>
							<dt>Client ID</dt>
							<dd class="mono">{item.client_id}</dd>
						</div>
						<div>
							<dt>Service address</dt>
							<dd class="mono">{item.service_address}</dd>
						</div>
						<div>
							<dt>User</dt>
							<dd>{item.user.name}</dd>
						</div>
						<div>
							<dt>Approved</dt>
							<dd>{date(item.created_at)}</dd>
						</div>
						<div>
							<dt>Expires</dt>
							<dd>{item.expires_at ? date(item.expires_at) : 'No expiry'}</dd>
						</div>
					</dl>
					{#if !item.revoked}<button
							class="secondary"
							disabled={busy !== null}
							onclick={() => revoke(item.id)}
							>{busy === item.id ? 'Revoking…' : 'Revoke approval'}</button
						>{/if}
				</article>
			{/each}
		{/if}
		{#if next}<div class="panel-bottom">
				<button class="secondary" disabled={loading} onclick={() => load(true)}>Load more</button>
			</div>{/if}
	</div>
</section>
