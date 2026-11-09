<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import {
		api,
		ApiError,
		date,
		installationState,
		loginUrl,
		message,
		result,
		type Installation
	} from '#lib/api.js';
	import { currentUser } from '#lib/session.svelte.js';
	let items = $state<Installation[]>([]);
	let next = $state<string | null | undefined>();
	let loading = $state(true);
	let error = $state('');
	let allowed = $state(false);
	async function load(more = false) {
		loading = true;
		error = '';
		try {
			const value = result(
				await api.GET('/web/installations', {
					params: { query: { page_size: 25, ...(more && next ? { page_token: next } : {}) } }
				})
			);
			items = more ? [...items, ...value.items] : value.items;
			next = value.next_page_token;
		} catch (e) {
			if (e instanceof ApiError && e.status === 401) {
				await goto(loginUrl());
				return;
			}
			error = message(e);
		} finally {
			loading = false;
		}
	}
	onMount(() => {
		void (async () => {
			try {
				const user = await currentUser();
				allowed = user.admin;
				if (allowed) await load();
				else loading = false;
			} catch (e) {
				if (e instanceof ApiError && e.status === 401) await goto(loginUrl());
				else {
					error = message(e);
					loading = false;
				}
			}
		})();
	});
</script>

<svelte:head><title>Installations · Waymark</title></svelte:head>
<section class="workspace">
	<div class="page-heading">
		<div>
			<p class="eyebrow">DASHBOARD</p>
			<h1>Installations</h1>
			<p class="muted">Recognize the clients connected to your Waymark.</p>
		</div>
		<button class="secondary" disabled={loading || !allowed} onclick={() => load()}
			>↻ <span>Refresh</span></button
		>
	</div>
	{#if error}<div class="banner error" role="alert">
			{error}<button class="quiet" onclick={() => load()}>Try again</button>
		</div>{/if}
	{#if !loading && !allowed && !error}
		<div class="panel empty">
			<span class="empty-icon" aria-hidden="true">↗</span>
			<h2>Administrator access required</h2>
			<p class="muted">Sign in with an administrator account to manage installations.</p>
			<a class="button secondary" href="/login">Switch account</a>
		</div>
	{:else}
		<div class="panel inventory" aria-busy={loading}>
			<div class="panel-heading">
				<h2>Client installations</h2>
				<span class="count">{items.length}{next ? '+' : ''}</span>
			</div>
			{#if loading && !items.length}<div class="empty">
					<p class="muted" role="status">Loading installations…</p>
				</div>
			{:else if !items.length && !error}<div class="empty">
					<span class="empty-icon" aria-hidden="true">↗</span>
					<h2>No installations yet</h2>
					<p class="muted">Start an installation on a client, then open its approval link here.</p>
				</div>
			{:else if items.length}
				<div class="table-scroll">
					<table>
						<thead
							><tr
								><th>Name</th><th>Status</th><th>Created / approved</th><th
									><span class="sr-only">Details</span></th
								></tr
							></thead
						><tbody>
							{#each items as item (item.id)}<tr
									><td
										><a class="item-name" href={`/installations/${encodeURIComponent(item.id)}`}
											>{item.name ?? 'Unnamed installation'}</a
										><span class="identifier">{item.id}</span></td
									><td
										><span
											class="status"
											class:positive={!!item.client_id && !item.revoked}
											class:pending={item.approved == null}>{installationState(item)}</span
										></td
									><td class="muted date">{date(item.created_at ?? item.approved_at)}</td><td
										><a
											class="row-link"
											href={`/installations/${encodeURIComponent(item.id)}`}
											aria-label={`View ${item.name ?? 'installation'}`}>↗</a
										></td
									></tr
								>{/each}
						</tbody>
					</table>
				</div>
			{/if}
			{#if next}<div class="panel-bottom">
					<button class="secondary" disabled={loading} onclick={() => load(true)}
						>{loading ? 'Loading…' : 'Load more'}</button
					>
				</div>{/if}
		</div>
	{/if}
</section>
