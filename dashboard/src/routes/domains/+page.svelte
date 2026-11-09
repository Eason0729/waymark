<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { api, ApiError, loginUrl, message, result, type DomainRegistration } from '#lib/api.js';
	import { currentUser } from '#lib/session.svelte.js';
	let items = $state<DomainRegistration[]>([]);
	let next = $state<string | null | undefined>();
	let names = $state<Record<string, string>>({});
	let loading = $state(true);
	let allowed = $state(false);
	let error = $state('');
	async function load(more = false) {
		loading = true;
		error = '';
		try {
			const value = result(
				await api.GET('/web/domains', {
					params: { query: { page_size: 25, ...(more && next ? { page_token: next } : {}) } }
				})
			);
			items = more ? [...items, ...value.items] : value.items;
			next = value.next_page_token;
			await Promise.allSettled(
				[...new Set(value.items.map((item) => item.client_id))].map(async (id) => {
					const installation = result(
						await api.GET('/web/installations/{id}', { params: { path: { id } } })
					);
					if (installation.name) names[id] = installation.name;
				})
			);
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
				allowed = (await currentUser()).admin;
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

<svelte:head><title>Domains · Waymark</title></svelte:head>
<section class="workspace">
	<div class="page-heading">
		<div>
			<p class="eyebrow">DASHBOARD</p>
			<h1>Domains</h1>
			<p class="muted">Registered services and their current activity.</p>
		</div>
		<button class="secondary" disabled={loading || !allowed} onclick={() => load()}
			>↻ <span>Refresh</span></button
		>
	</div>
	{#if error}<div class="banner error" role="alert">
			{error}<button class="quiet" onclick={() => load()}>Try again</button>
		</div>{/if}
	{#if !loading && !allowed && !error}<div class="panel empty">
			<h2>Administrator access required</h2>
			<p class="muted">Sign in with an administrator account to manage domains.</p>
			<a class="button secondary" href="/login">Switch account</a>
		</div>
	{:else}<div class="panel inventory" aria-busy={loading}>
			<div class="panel-heading">
				<h2>Domain registrations</h2>
				<span class="count">{items.length}{next ? '+' : ''}</span>
			</div>
			{#if loading && !items.length}<div class="empty">
					<p class="muted" role="status">Loading registrations…</p>
				</div>
			{:else if !items.length && !error}<div class="empty">
					<h2>No registrations yet</h2>
					<p class="muted">Expose a service through Edge or Devkit to register its hostname.</p>
				</div>
			{:else if items.length}<div class="table-scroll">
					<table>
						<thead
							><tr
								><th>Hostname / paths</th><th>Activity</th><th>Installation</th><th
									><span class="sr-only">Details</span></th
								></tr
							></thead
						><tbody>
							{#each items as item (item.id)}<tr
									><td
										><a class="item-name" href={`/domains/${encodeURIComponent(item.id)}`}
											>{item.hostname}</a
										><span class="identifier">{item.paths.join(', ')}</span></td
									><td
										><span class="status" class:positive={item.active}
											>{item.active ? 'Active' : 'Inactive'}</span
										></td
									><td
										><a href={`/installations/${encodeURIComponent(item.client_id)}`}
											>{names[item.client_id] ?? item.client_id}</a
										></td
									><td
										><a
											class="row-link"
											href={`/domains/${encodeURIComponent(item.id)}`}
											aria-label={`View ${item.hostname}`}>↗</a
										></td
									></tr
								>{/each}
						</tbody>
					</table>
				</div>{/if}
			{#if next}<div class="panel-bottom">
					<button class="secondary" disabled={loading} onclick={() => load(true)}
						>{loading ? 'Loading…' : 'Load more'}</button
					>
				</div>{/if}
		</div>{/if}
</section>
