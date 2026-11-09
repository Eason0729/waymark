<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import {
		api,
		ApiError,
		csrf,
		loginUrl,
		message,
		result,
		type DomainRegistration
	} from '#lib/api.js';
	import { currentUser } from '#lib/session.svelte.js';
	let item = $state<DomainRegistration | null>(null);
	let installationName = $state('');
	let error = $state('');
	let loading = $state(true);
	let deleting = $state(false);
	async function load() {
		loading = true;
		error = '';
		try {
			await currentUser();
			item = result(
				await api.GET('/web/domains/{id}', { params: { path: { id: page.params.id! } } })
			);
			const installation = await api.GET('/web/installations/{id}', {
				params: { path: { id: item.client_id } }
			});
			installationName = installation.data?.name ?? item.client_id;
		} catch (e) {
			if (e instanceof ApiError && e.status === 401) await goto(loginUrl());
			else error = message(e);
		} finally {
			loading = false;
		}
	}
	async function remove() {
		if (!item || item.active || !window.confirm(`Delete the registration for ${item.hostname}?`))
			return;
		deleting = true;
		error = '';
		try {
			result(
				await api.DELETE('/web/domains/{id}', { params: { path: { id: item.id }, header: csrf } })
			);
			await goto('/domains');
		} catch (e) {
			if (e instanceof ApiError && e.status === 401) {
				await goto(loginUrl());
				return;
			}
			error = message(e);
			// The server can observe activity after this page was loaded.
			if (e instanceof ApiError && e.status === 409) {
				const refreshed = await api
					.GET('/web/domains/{id}', { params: { path: { id: item.id } } })
					.catch(() => null);
				if (refreshed?.data) item = refreshed.data;
			}
		} finally {
			deleting = false;
		}
	}
	onMount(() => {
		void load();
	});
</script>

<svelte:head><title>{item?.hostname ?? 'Domain'} · Waymark</title></svelte:head>
<section class="workspace detail-page">
	<a class="back-link" href="/domains">← Domains</a>
	<div class="page-heading">
		<div>
			<p class="eyebrow">DOMAIN REGISTRATION</p>
			<h1>{item?.hostname ?? 'Domain details'}</h1>
		</div>
		<button class="secondary" disabled={loading || deleting} onclick={load}>Refresh</button>
	</div>
	{#if error}<div class="banner error" role="alert">{error}</div>{/if}
	<div class="panel detail-card" aria-busy={loading || deleting}>
		{#if loading}<p class="muted" role="status">Loading registration…</p>{:else if item}
			<dl class="request-details">
				<div>
					<dt>Activity</dt>
					<dd>
						<span class="status" class:positive={item.active}
							>{item.active ? 'Active' : 'Inactive'}</span
						>
					</dd>
				</div>
				<div>
					<dt>Hostname</dt>
					<dd>{item.hostname}</dd>
				</div>
				<div>
					<dt>Paths</dt>
					<dd>
						{#each item.paths as path}<div class="mono">{path}</div>{/each}
					</dd>
				</div>
				<div>
					<dt>Installation</dt>
					<dd>
						<a href={`/installations/${encodeURIComponent(item.client_id)}`}
							>{installationName || item.client_id}</a
						>
					</dd>
				</div>
				<div>
					<dt>Registration ID</dt>
					<dd class="mono">{item.id}</dd>
				</div>
			</dl>
			<p class="muted">
				{item.active
					? 'Stop the service before deleting its registration.'
					: 'Deletion checks that the service stays inactive for two seconds.'}
			</p>
			<button class="secondary" disabled={item.active || deleting} onclick={remove}
				>{deleting ? 'Checking activity…' : 'Delete registration'}</button
			>
		{/if}
	</div>
</section>
