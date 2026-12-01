<script lang="ts">
	import { goto } from '$app/navigation';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { RefreshCw } from '@lucide/svelte';
	import { api, ApiError, csrf, result } from '#lib/api/client.js';
	import { errorMessage } from '#lib/api/errors.js';
	import { domainQuery, installationsQuery, queryKeys } from '#lib/api/queries.js';
	import { domainStatus } from '#lib/utils/format.js';
	import Button from '#lib/ui/Button.svelte';
	import ConfirmDialog from '#lib/ui/ConfirmDialog.svelte';
	import DetailItem from '#lib/ui/DetailItem.svelte';
	import DetailList from '#lib/ui/DetailList.svelte';
	import Dialog from '#lib/ui/Dialog.svelte';
	import ErrorMessage from '#lib/ui/ErrorMessage.svelte';
	import StatusBadge from '#lib/ui/StatusBadge.svelte';
	import { fieldHintClass, loadingClass } from '#lib/ui/styles.js';
	import type { PageProps } from './$types';

	let { params }: PageProps = $props();
	const queryClient = useQueryClient();
	const detail = createQuery(() => domainQuery(params.id));
	const installations = createQuery(() => installationsQuery());

	const item = $derived(detail.data);
	const title = $derived(item?.hostname ?? 'Domain');
	const installationUrl = $derived(item && `/installations/${encodeURIComponent(item.client_id)}`);
	const installationName = $derived(
		item
			? (installations.data?.find((entry) => entry.id === item.client_id)?.name ?? item.client_id)
			: ''
	);
	let confirming = $state<string | null>(null);

	const remove = createMutation(() => ({
		mutationFn: async (force: boolean): Promise<'confirm' | 'deleted' | 'skip'> => {
			const domain = item;
			if (!domain || domain.active) return 'skip';
			try {
				result(
					await api.DELETE('/web/domains/{id}', {
						params: { path: { id: domain.id }, query: { force }, header: csrf }
					})
				);
				return 'deleted';
			} catch (e) {
				if (!force && e instanceof ApiError && e.code === 'route_recently_online') {
					confirming = domain.id;
					return 'confirm';
				}
				// The server can observe activity after this drawer was loaded.
				if (e instanceof ApiError && e.status === 409) void detail.refetch();
				throw e;
			}
		},
		onSuccess: async (outcome) => {
			if (outcome !== 'deleted') return;
			void queryClient.invalidateQueries({ queryKey: queryKeys.domains });
			await goto('/');
		}
	}));

	function refresh() {
		remove.reset();
		void detail.refetch();
	}

	const busy = $derived(detail.isFetching || remove.isPending);
</script>

<svelte:head><title>{title} · Waymark</title></svelte:head>
<Dialog {title} onclose={() => void goto('/')}>
	{#snippet actions()}
		<Button
			variant="icon"
			aria-label="Refresh domain"
			title="Refresh"
			disabled={busy}
			onclick={refresh}
		>
			<RefreshCw size={16} />
		</Button>
	{/snippet}
	<ErrorMessage error={errorMessage(remove.error ?? detail.error)} variant="banner" />
	{#if item}
		<DetailList {busy}>
			<DetailItem label="Activity"><StatusBadge {...domainStatus(item)} /></DetailItem>
			<DetailItem label="Hostname" copy={`https://${item.hostname}`}>{item.hostname}</DetailItem>
			<DetailItem label="Installation">
				<a href={installationUrl}>{installationName}</a>
			</DetailItem>
			<DetailItem label="Registration ID" mono copy={item.id}>{item.id}</DetailItem>
		</DetailList>
		{#if item.active}
			<p class={fieldHintClass}>Stop the service to delete it.</p>
		{/if}
		<Button
			variant="secondary"
			busy={remove.isPending}
			busyLabel="Deleting…"
			disabled={item.active || busy}
			onclick={() => remove.mutate(false)}
		>
			Delete registration
		</Button>
	{:else if !detail.error}
		<p class={loadingClass}>Loading…</p>
	{/if}
</Dialog>

{#if item && confirming === item.id}
	<ConfirmDialog
		title="Delete registration"
		label="Delete"
		danger
		onconfirm={() => remove.mutate(true)}
		onclose={() => (confirming = null)}
	>
		The service for {item.hostname} was recently online. Delete its registration?
	</ConfirmDialog>
{/if}
