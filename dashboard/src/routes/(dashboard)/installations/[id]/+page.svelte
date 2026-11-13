<script lang="ts">
	import { closeDetail } from '#lib/dashboard.svelte.js';
	import { StreamedDetail } from '#lib/detail.svelte.js';
	import { date, installationStatus } from '#lib/format.js';
	import { placeholderInstallation } from '#lib/placeholder.js';
	import DetailItem from '#lib/DetailItem.svelte';
	import DetailList from '#lib/DetailList.svelte';
	import Dialog from '#lib/Dialog.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import StatusBadge from '#lib/StatusBadge.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const view = new StreamedDetail(() => data.detail);
	// Until the first detail arrives, placeholder values keep the drawer's layout.
	const placeholder = $derived(!view.detail);
	const item = $derived(view.detail?.value ?? (placeholder ? placeholderInstallation : null));
	const title = $derived(view.detail?.value?.name ?? 'Installation');
	const pending = $derived(item?.approved == null);
	const reviewUrl = $derived(item && `/approve?id=${encodeURIComponent(item.id)}`);
	const created = $derived(date(item?.created_at));
	const approved = $derived(date(item?.approved_at));
	const expires = $derived(date(item?.expires_at));
</script>

<svelte:head><title>{title} · Waymark</title></svelte:head>
<Dialog {title} onclose={closeDetail}>
	<ErrorMessage error={view.detail?.error ?? ''} variant="banner" />
	{#if item}<div class:loading={placeholder} inert={placeholder} aria-hidden={placeholder}>
			<DetailList busy={view.loading}>
				<DetailItem label="Status"><StatusBadge {...installationStatus(item)} /></DetailItem>
				<DetailItem label="Installation ID" mono copy={item.id}>{item.id}</DetailItem>
				{#if item.client_id}<DetailItem label="Client ID" mono copy={item.client_id}
						>{item.client_id}</DetailItem
					>
				{:else}<DetailItem label="Client ID" mono>—</DetailItem>{/if}
				<DetailItem label="Created" copy={created}>{created}</DetailItem>
				<DetailItem label="Approved" copy={approved}>{approved}</DetailItem>
				{#if pending}<DetailItem label="Expires" copy={expires}>{expires}</DetailItem>{/if}
			</DetailList>
			{#if pending}<a class="button primary" href={reviewUrl}>Review request</a>{/if}
		</div>{/if}
</Dialog>
