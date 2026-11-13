<script lang="ts">
	import { invalidate } from '$app/navigation';
	import { RefreshCw } from '@lucide/svelte';
	import { api, ApiError, csrf, result } from '#lib/api.js';
	import { Action } from '#lib/action.svelte.js';
	import { domainStatus } from '#lib/format.js';
	import { session } from '#lib/session.svelte.js';
	import { closeDetail, dashboardLists } from '#lib/dashboard.svelte.js';
	import BusyButton from '#lib/BusyButton.svelte';
	import ConfirmDialog from '#lib/ConfirmDialog.svelte';
	import DetailItem from '#lib/DetailItem.svelte';
	import DetailList from '#lib/DetailList.svelte';
	import Dialog from '#lib/Dialog.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import StatusBadge from '#lib/StatusBadge.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const item = $derived(data.value?.domain);
	const title = $derived(item?.hostname ?? 'Domain');
	const installationUrl = $derived(item && `/installations/${encodeURIComponent(item.client_id)}`);
	let confirming = $state(false);
	const refresh = new Action(async () => {
		remove.error = '';
		await invalidate('app:domain');
	});
	const remove = new Action(async () => {
		if (!item || item.active) return;
		try {
			result(
				await api.DELETE('/web/domains/{id}', { params: { path: { id: item.id }, header: csrf } })
			);
		} catch (e) {
			// The server can observe activity after this drawer was loaded.
			if (e instanceof ApiError && e.status === 409) await invalidate('app:domain');
			throw e;
		}
		const domains = dashboardLists(session.user!.id).domains;
		domains.items = domains.items.filter((domain) => domain.id !== item.id);
		await closeDetail();
	});
	const busy = $derived(refresh.busy || remove.busy);
</script>

<svelte:head><title>{title} · Waymark</title></svelte:head>
<Dialog {title} onclose={closeDetail}>
	{#snippet actions()}<button
			class="icon-button"
			aria-label="Refresh domain"
			title="Refresh"
			disabled={busy}
			onclick={() => refresh.run()}><RefreshCw size={16} /></button
		>{/snippet}
	<ErrorMessage error={remove.error || data.error} variant="banner" />
	{#if item}
		<DetailList {busy}>
			<DetailItem label="Activity"><StatusBadge {...domainStatus(item)} /></DetailItem>
			<DetailItem label="Hostname" copy={`https://${item.hostname}`}>{item.hostname}</DetailItem>
			<DetailItem label="Installation"
				><a href={installationUrl}>{data.value?.installationName}</a></DetailItem
			>
			<DetailItem label="Registration ID" mono copy={item.id}>{item.id}</DetailItem>
		</DetailList>
		{#if item.active}<p class="field-hint">Stop the service to delete it.</p>{/if}
		<BusyButton
			class="secondary"
			busy={remove.busy}
			disabled={item.active}
			label="Delete registration"
			busyLabel="Deleting…"
			onclick={() => (confirming = true)}
		/>
	{/if}
</Dialog>
{#if confirming && item}<ConfirmDialog
		title="Delete registration"
		label="Delete"
		danger
		onconfirm={() => remove.run()}
		onclose={() => (confirming = false)}>Delete the registration for {item.hostname}?</ConfirmDialog
	>{/if}
