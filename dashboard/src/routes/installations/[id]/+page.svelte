<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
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
	let item = $state<Installation | null>(null);
	let error = $state('');
	let loading = $state(true);
	onMount(() => {
		void (async () => {
			try {
				await currentUser();
				const id = page.params.id;
				if (!id) throw new ApiError(404, 'installation_unknown');
				item = result(await api.GET('/web/installations/{id}', { params: { path: { id } } }));
			} catch (e) {
				if (e instanceof ApiError && e.status === 401) {
					await goto(loginUrl());
					return;
				}
				error = message(e);
			} finally {
				loading = false;
			}
		})();
	});
</script>

<svelte:head><title>{item?.name ?? 'Installation'} · Waymark</title></svelte:head>
<section class="workspace detail-page">
	<a class="back-link" href="/">← Installations</a>
	<div class="page-heading">
		<div>
			<p class="eyebrow">INSTALLATION</p>
			<h1>{item?.name ?? 'Installation details'}</h1>
		</div>
	</div>
	<div class="panel detail-card" aria-busy={loading}>
		{#if loading}<p class="muted" role="status">Loading installation…</p>{:else if error}<p
				class="form-error"
				role="alert"
			>
				{error}
			</p>{:else if item}
			<dl class="request-details">
				<div>
					<dt>Status</dt>
					<dd><span class="status">{installationState(item)}</span></dd>
				</div>
				<div>
					<dt>Installation ID</dt>
					<dd class="mono">{item.id}</dd>
				</div>
				<div>
					<dt>Client ID</dt>
					<dd class="mono">{item.client_id ?? '—'}</dd>
				</div>
				<div>
					<dt>Created</dt>
					<dd>{date(item.created_at)}</dd>
				</div>
				<div>
					<dt>Approved</dt>
					<dd>{date(item.approved_at)}</dd>
				</div>
				{#if item.approved == null}<div>
						<dt>Expires</dt>
						<dd>{date(item.expires_at)}</dd>
					</div>{/if}
			</dl>
			{#if item.approved == null}<a
					class="button primary"
					href={`/approve?id=${encodeURIComponent(item.id)}`}
					>Review request <span aria-hidden="true">↗</span></a
				>{/if}
		{/if}
	</div>
</section>
