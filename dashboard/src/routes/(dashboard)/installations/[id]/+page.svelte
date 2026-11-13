<script lang="ts">
	import { closeDetail } from '#lib/dashboard.svelte.js';
	import { date, installationStatus } from '#lib/format.js';
	import DetailItem from '#lib/DetailItem.svelte';
	import DetailList from '#lib/DetailList.svelte';
	import Dialog from '#lib/Dialog.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import StatusBadge from '#lib/StatusBadge.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const item = $derived(data.value);
	const title = $derived(item?.name ?? 'Installation');
	const pending = $derived(item?.approved == null);
	const reviewUrl = $derived(item && `/approve?id=${encodeURIComponent(item.id)}`);
</script>

<svelte:head><title>{title} · Waymark</title></svelte:head>
<Dialog {title} onclose={closeDetail}>
	<ErrorMessage error={data.error} variant="banner" />
	{#if item}
		<DetailList>
			<DetailItem label="Status"><StatusBadge {...installationStatus(item)} /></DetailItem>
			<DetailItem label="Installation ID" mono copy={item.id}>{item.id}</DetailItem>
			{#if item.client_id}<DetailItem label="Client ID" mono copy={item.client_id}
					>{item.client_id}</DetailItem
				>
			{:else}<DetailItem label="Client ID" mono>—</DetailItem>{/if}
			<DetailItem label="Created" copy={date(item.created_at)}>{date(item.created_at)}</DetailItem>
			<DetailItem label="Approved" copy={date(item.approved_at)}
				>{date(item.approved_at)}</DetailItem
			>
			{#if pending}<DetailItem label="Expires" copy={date(item.expires_at)}
					>{date(item.expires_at)}</DetailItem
				>{/if}
		</DetailList>
		{#if pending}<a class="button primary" href={reviewUrl}>Review request</a>{/if}
	{/if}
</Dialog>
