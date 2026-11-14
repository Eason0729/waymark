<script lang="ts">
	import { invalidate } from '$app/navigation';
	import { RefreshCw } from '@lucide/svelte';
	import { Action } from '#lib/action.svelte.js';
	import { closeDetail } from '#lib/dashboard.svelte.js';
	import { StreamedDetail } from '#lib/detail.svelte.js';
	import { placeholderInstallation } from '#lib/placeholder.js';
	import Dialog from '#lib/Dialog.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import InstallationDetail from './InstallationDetail.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const view = new StreamedDetail(() => data.detail);
	const value = $derived(view.detail?.value);
	const title = $derived(value?.name ?? 'Installation');
	const refresh = new Action(() => invalidate('app:installation'));
</script>

<svelte:head><title>{title} · Waymark</title></svelte:head>
<Dialog {title} onclose={closeDetail}>
	{#snippet actions()}<button
			class="icon-button"
			aria-label="Refresh installation"
			title="Refresh"
			disabled={view.loading || refresh.busy}
			onclick={() => refresh.run()}><RefreshCw size={16} /></button
		>{/snippet}
	<ErrorMessage error={view.detail?.error ?? ''} variant="banner" />
	<!-- Until the first detail arrives, placeholder values keep the drawer's layout. -->
	{#if value}{#key value.id}<InstallationDetail installation={value} loading={view.loading} />{/key}
	{:else if !view.detail}<div class="loading" inert aria-hidden="true">
			<InstallationDetail installation={placeholderInstallation} placeholder />
		</div>{/if}
</Dialog>
