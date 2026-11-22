<script lang="ts">
	import { untrack } from 'svelte';
	import { RefreshCw } from '@lucide/svelte';
	import { api, result } from '#lib/api.js';
	import { closeDetail } from '#lib/dashboard.js';
	import { Loaded } from '#lib/loaded.svelte.js';
	import Dialog from '#lib/Dialog.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import InstallationDetail from './InstallationDetail.svelte';
	import type { PageProps } from './$types';

	let { params }: PageProps = $props();
	const installation = new Loaded(async () =>
		result(await api.GET('/web/installations/{id}', { params: { path: { id: params.id } } }))
	);
	// Its card loads the domains once the installation is shown.
	const domains = new Loaded(async () =>
		result(await api.GET('/web/domains')).filter((item) => item.client_id === params.id)
	);
	function refresh() {
		void installation.load();
		void domains.load();
	}
	$effect(() => {
		void params.id; // Another installation loads in place of this one.
		untrack(installation.load);
	});
	const value = $derived(installation.value);
	const title = $derived(value?.name ?? 'Installation');
</script>

<svelte:head><title>{title} · Waymark</title></svelte:head>
<Dialog {title} onclose={closeDetail}>
	{#snippet actions()}<button
			class="icon-button"
			aria-label="Refresh installation"
			title="Refresh"
			disabled={installation.loading || domains.loading}
			onclick={refresh}><RefreshCw size={16} /></button
		>{/snippet}
	<ErrorMessage error={installation.error} variant="banner" />
	{#if value}{#key value.id}<InstallationDetail
				installation={value}
				{domains}
				loading={installation.loading}
				{refresh}
			/>{/key}
	{:else if !installation.error}<p class="loading">Loading…</p>{/if}
</Dialog>
