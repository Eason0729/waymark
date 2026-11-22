<script lang="ts">
	import { untrack } from 'svelte';
	import { RefreshCw } from '@lucide/svelte';
	import { api, ApiError, csrf, result } from '#lib/api.js';
	import { Action } from '#lib/action.svelte.js';
	import { domainStatus } from '#lib/format.js';
	import { Loaded } from '#lib/loaded.svelte.js';
	import { closeDetail, dashboardLists } from '#lib/dashboard.js';
	import BusyButton from '#lib/BusyButton.svelte';
	import ConfirmDialog from '#lib/ConfirmDialog.svelte';
	import DetailItem from '#lib/DetailItem.svelte';
	import DetailList from '#lib/DetailList.svelte';
	import Dialog from '#lib/Dialog.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import StatusBadge from '#lib/StatusBadge.svelte';
	import type { PageProps } from './$types';

	let { params }: PageProps = $props();
	const { domains } = dashboardLists();
	const detail = new Loaded(async () => {
		const domain = result(
			await api.GET('/web/domains/{id}', { params: { path: { id: params.id } } })
		);
		const installation = await api.GET('/web/installations/{id}', {
			params: { path: { id: domain.client_id } }
		});
		return { domain, installationName: installation.data?.name ?? domain.client_id };
	});
	$effect(() => {
		void params.id; // Another domain loads in place of this one.
		untrack(detail.load);
	});
	const item = $derived(detail.value?.domain);
	const title = $derived(item?.hostname ?? 'Domain');
	const installationUrl = $derived(item && `/installations/${encodeURIComponent(item.client_id)}`);
	let confirming = $state<string | null>(null);
	const remove = new Action(async (force: boolean) => {
		const domain = item;
		if (!domain || domain.active) return;
		try {
			result(
				await api.DELETE('/web/domains/{id}', {
					params: { path: { id: domain.id }, query: { force }, header: csrf }
				})
			);
		} catch (e) {
			if (!force && e instanceof ApiError && e.code === 'route_recently_online') {
				confirming = domain.id;
				return;
			}
			// The server can observe activity after this drawer was loaded.
			if (e instanceof ApiError && e.status === 409) void detail.load();
			throw e;
		}
		void domains.load();
		await closeDetail();
	});
	function refresh() {
		remove.error = '';
		void detail.load();
	}
	const busy = $derived(detail.loading || remove.busy);
</script>

<svelte:head><title>{title} · Waymark</title></svelte:head>
<Dialog {title} onclose={closeDetail}>
	{#snippet actions()}<button
			class="icon-button"
			aria-label="Refresh domain"
			title="Refresh"
			disabled={busy}
			onclick={refresh}><RefreshCw size={16} /></button
		>{/snippet}
	<ErrorMessage error={remove.error || detail.error} variant="banner" />
	{#if item}<DetailList {busy}>
			<DetailItem label="Activity"><StatusBadge {...domainStatus(item)} /></DetailItem>
			<DetailItem label="Hostname" copy={`https://${item.hostname}`}>{item.hostname}</DetailItem>
			<DetailItem label="Installation"
				><a href={installationUrl}>{detail.value?.installationName}</a></DetailItem
			>
			<DetailItem label="Registration ID" mono copy={item.id}>{item.id}</DetailItem>
		</DetailList>
		{#if item.active}<p class="field-hint">Stop the service to delete it.</p>{/if}
		<BusyButton
			class="secondary"
			busy={remove.busy}
			disabled={item.active || busy}
			label="Delete registration"
			busyLabel="Deleting…"
			onclick={() => remove.run(false)}
		/>
	{:else if !detail.error}<p class="loading">Loading…</p>{/if}
</Dialog>
{#if item && confirming === item.id}<ConfirmDialog
		title="Delete registration"
		label="Delete"
		danger
		onconfirm={() => remove.run(true)}
		onclose={() => (confirming = null)}
		>The service for {item.hostname} was recently online. Delete its registration?</ConfirmDialog
	>{/if}
