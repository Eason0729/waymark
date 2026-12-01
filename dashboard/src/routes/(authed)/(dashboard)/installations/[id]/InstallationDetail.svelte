<script lang="ts">
	import { goto } from '$app/navigation';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { api, ApiError, csrf, result, type Installation } from '#lib/api/client.js';
	import { errorMessage } from '#lib/api/errors.js';
	import { domainsQuery, queryKeys } from '#lib/api/queries.js';
	import { connectionStatus, date, domainStatus, installationStatus } from '#lib/utils/format.js';
	import Button from '#lib/ui/Button.svelte';
	import Card from '#lib/ui/Card.svelte';
	import ConfirmDialog from '#lib/ui/ConfirmDialog.svelte';
	import DetailItem from '#lib/ui/DetailItem.svelte';
	import DetailList from '#lib/ui/DetailList.svelte';
	import ErrorMessage from '#lib/ui/ErrorMessage.svelte';
	import ListRow from '#lib/ui/ListRow.svelte';
	import StatusBadge from '#lib/ui/StatusBadge.svelte';
	import {
		actionsClass,
		buttonClasses,
		fieldHintClass,
		heading2Class,
		settingsCardClass,
		settingsStackClass
	} from '#lib/ui/styles.js';

	let {
		installation: item,
		loading = false,
		refresh
	}: {
		installation: Installation;
		/** A newer detail of this installation is loading. */
		loading?: boolean;
		/** Load the installation and its domains again. */
		refresh: () => void;
	} = $props();

	const headingId = $props.id();
	const queryClient = useQueryClient();
	const allDomains = createQuery(() => domainsQuery());
	const ownedDomains = $derived(allDomains.data?.filter((entry) => entry.client_id === item.id));
	const installed = $derived(item.client_id != null);
	const pending = $derived(item.approved == null);
	const reviewUrl = $derived(`/approve?id=${encodeURIComponent(item.id)}`);
	const created = $derived(date(item.created_at));
	const approved = $derived(date(item.approved_at));
	const expires = $derived(date(item.expires_at));
	// Core refuses deletion while any domain remains.
	const hasDomains = $derived(!!ownedDomains?.length);
	let confirming = $state<string | null>(null);

	const remove = createMutation(() => ({
		mutationFn: async (force: boolean): Promise<'confirm' | 'deleted'> => {
			const id = item.id;
			try {
				result(
					await api.DELETE('/web/installations/{id}', {
						params: { path: { id }, query: { force }, header: csrf }
					})
				);
				return 'deleted';
			} catch (e) {
				if (!force && e instanceof ApiError && e.code === 'installation_recently_connected') {
					if (item.id === id) confirming = id;
					return 'confirm';
				}
				// The server can observe a connection or a domain after this drawer was loaded.
				if (e instanceof ApiError && e.status === 409) refresh();
				throw e;
			}
		},
		onSuccess: async (outcome) => {
			if (outcome !== 'deleted') return;
			void queryClient.invalidateQueries({ queryKey: queryKeys.installations });
			await goto('/');
		}
	}));
</script>

<ErrorMessage error={errorMessage(remove.error)} variant="banner" />
<DetailList busy={loading || remove.isPending}>
	<DetailItem label="Status"><StatusBadge {...installationStatus(item)} /></DetailItem>
	{#if installed}
		<DetailItem label="Connection"><StatusBadge {...connectionStatus(item)} /></DetailItem>
	{/if}
	<DetailItem label="Installation ID" mono copy={item.id}>{item.id}</DetailItem>
	{#if item.client_id}
		<DetailItem label="Client ID" mono copy={item.client_id}>{item.client_id}</DetailItem>
	{:else}
		<DetailItem label="Client ID" mono>—</DetailItem>
	{/if}
	<DetailItem label="Created" copy={created}>{created}</DetailItem>
	<DetailItem label="Approved" copy={approved}>{approved}</DetailItem>
	{#if pending}
		<DetailItem label="Expires" copy={expires}>{expires}</DetailItem>
	{/if}
</DetailList>
{#if pending}
	<a class={buttonClasses('primary')} href={reviewUrl}>Review request</a>
{/if}
{#if installed}
	<div class="{settingsStackClass} mt-4">
		<Card
			title="Domains"
			items={ownedDomains}
			fetching={allDomains.isFetching}
			onrefresh={() => void allDomains.refetch()}
			error={errorMessage(allDomains.error)}
			empty="No domains"
			wide
		>
			{#snippet row(domain)}
				<ListRow href={`/domains/${encodeURIComponent(domain.id)}`} title={domain.hostname}>
					{#snippet trailing()}
						<StatusBadge {...domainStatus(domain)} />
					{/snippet}
				</ListRow>
			{/snippet}
		</Card>
		<section class={settingsCardClass} aria-labelledby={headingId}>
			<h2 id={headingId} class={heading2Class}>Delete installation</h2>
			{#if item.used_by_core}
				<p class={fieldHintClass}>Core uses this installation, so it cannot be deleted.</p>
			{:else}
				{#if item.connected}
					<p class={fieldHintClass}>Stop its Edge or Devkit to delete it.</p>
				{/if}
				{#if hasDomains}
					<p class={fieldHintClass}>
						Delete its domains first: open each domain above and delete it.
					</p>
				{/if}
				<div class={actionsClass}>
					<Button
						variant="danger"
						busy={remove.isPending}
						busyLabel="Deleting…"
						disabled={item.connected ||
							hasDomains ||
							!ownedDomains ||
							allDomains.isFetching ||
							loading}
						onclick={() => remove.mutate(false)}
					>
						Delete installation
					</Button>
				</div>
			{/if}
		</section>
	</div>
{/if}

{#if confirming === item.id}
	<ConfirmDialog
		title="Delete installation"
		label="Delete"
		danger
		onconfirm={() => remove.mutate(true)}
		onclose={() => (confirming = null)}
	>
		{item.name ?? 'This installation'} was recently connected. Deleting it removes its Cloudflare tunnel.
	</ConfirmDialog>
{/if}
