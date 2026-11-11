<script lang="ts">
	import { onMount } from 'svelte';
	import { api, csrf, date, result, type Session } from './api';
	import { accountError } from './accounts';
	import { currentUser } from './session.svelte';
	let { userId }: { userId?: string } = $props();
	let items = $state<Session[]>([]);
	let next = $state<string | null | undefined>();
	let loading = $state(true);
	let busy = $state<string | null>(null);
	let error = $state('');
	async function load(more = false) {
		loading = true;
		error = '';
		try {
			const value = result(
				await api.GET('/web/sessions', {
					params: {
						query: {
							page_size: 10,
							revoked: false,
							...(userId ? { user_id: userId } : {}),
							...(more && next ? { page_token: next } : {})
						}
					}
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
	async function revoke(id: string) {
		if (!window.confirm('Revoke this session? If it is yours, you will need to sign in again.'))
			return;
		busy = id;
		error = '';
		try {
			result(
				await api.DELETE('/web/sessions/{session_id}', {
					params: { path: { session_id: id }, header: csrf }
				})
			);
			await currentUser();
			await load();
		} catch (e) {
			error = await accountError(e);
		} finally {
			busy = null;
		}
	}
	onMount(() => {
		void load();
	});
</script>

<section class="panel settings-card" aria-labelledby="sessions-title" aria-busy={loading}>
	<div class="section-heading">
		<h2 id="sessions-title">Sessions</h2>
		<button class="quiet" onclick={() => load()} disabled={loading || !!busy}
			>Refresh sessions</button
		>
	</div>
	<p class="muted">Revoking a session ends its access to Waymark and your services.</p>
	{#if error}<p class="form-error" role="alert">{error}</p>{/if}
	{#if loading && !items.length}<p class="muted" role="status">Loading sessions…</p>
	{:else if !items.length}<p class="muted">No sessions.</p>
	{:else}<ul class="session-list">
			{#each items as item (item.id)}<li>
					<div>
						<span class="identifier">{item.id}</span>
						<p class="field-hint">
							Created {date(item.created_at)}<br />Expires {date(item.expires_at)}
						</p>
					</div>
					{#if new Date(item.expires_at).getTime() > Date.now()}<button
							class="secondary"
							disabled={!!busy || loading}
							onclick={() => revoke(item.id)}
							>{busy === item.id ? 'Revoking…' : 'Revoke session'}</button
						>
					{:else}<span class="status">Expired</span>{/if}
				</li>{/each}
		</ul>{/if}
	{#if next}<button class="secondary" disabled={loading || !!busy} onclick={() => load(true)}
			>Load more sessions</button
		>{/if}
</section>
