<script lang="ts">
	import { goto } from '$app/navigation';
	import { createQuery } from '@tanstack/svelte-query';
	import { RefreshCw } from '@lucide/svelte';
	import { errorMessage } from '#lib/api/errors.js';
	import { domainsQuery, installationQuery } from '#lib/api/queries.js';
	import Button from '#lib/ui/Button.svelte';
	import Dialog from '#lib/ui/Dialog.svelte';
	import ErrorMessage from '#lib/ui/ErrorMessage.svelte';
	import { loadingClass } from '#lib/ui/styles.js';
	import InstallationDetail from './InstallationDetail.svelte';
	import type { PageProps } from './$types';

	let { params }: PageProps = $props();
	const installation = createQuery(() => installationQuery(params.id));
	const domains = createQuery(() => domainsQuery());

	function refresh() {
		void installation.refetch();
		void domains.refetch();
	}

	const value = $derived(installation.data);
	const title = $derived(value?.name ?? 'Installation');
</script>

<svelte:head><title>{title} · Waymark</title></svelte:head>
<Dialog {title} onclose={() => void goto('/')}>
	{#snippet actions()}
		<Button
			variant="icon"
			aria-label="Refresh installation"
			title="Refresh"
			disabled={installation.isFetching || domains.isFetching}
			onclick={refresh}
		>
			<RefreshCw size={16} />
		</Button>
	{/snippet}
	<ErrorMessage error={errorMessage(installation.error)} variant="banner" />
	{#if value}
		{#key value.id}
			<InstallationDetail installation={value} loading={installation.isFetching} {refresh} />
		{/key}
	{:else if !installation.error}
		<p class={loadingClass}>Loading…</p>
	{/if}
</Dialog>
