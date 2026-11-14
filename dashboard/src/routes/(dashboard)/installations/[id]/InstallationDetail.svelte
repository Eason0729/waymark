<script lang="ts">
	import { invalidate } from '$app/navigation';
	import { untrack } from 'svelte';
	import {
		api,
		ApiError,
		csrf,
		result,
		type DomainRegistration,
		type Installation
	} from '#lib/api.js';
	import { Action } from '#lib/action.svelte.js';
	import { closeDetail, dashboardLists } from '#lib/dashboard.svelte.js';
	import { connectionStatus, date, domainStatus, installationStatus } from '#lib/format.js';
	import { fetchInstallationDomains } from '#lib/lists.js';
	import { PagedList } from '#lib/paged.svelte.js';
	import { never, placeholderRows } from '#lib/placeholder.js';
	import { session } from '#lib/session.svelte.js';
	import BusyButton from '#lib/BusyButton.svelte';
	import Card from '#lib/Card.svelte';
	import ConfirmDialog from '#lib/ConfirmDialog.svelte';
	import DetailItem from '#lib/DetailItem.svelte';
	import DetailList from '#lib/DetailList.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import ListRow from '#lib/ListRow.svelte';
	import StatusBadge from '#lib/StatusBadge.svelte';

	// The domain list belongs to one installation; the caller creates a new instance for another.
	let {
		installation: item,
		loading = false,
		placeholder = false
	}: {
		installation: Installation;
		/** A newer detail of this installation is loading. */
		loading?: boolean;
		/** Placeholder values shown while the installation loads; nothing is requested. */
		placeholder?: boolean;
	} = $props();
	const headingId = $props.id();
	// svelte-ignore state_referenced_locally
	const id = item.id;
	const domains = new PagedList<DomainRegistration>(
		// svelte-ignore state_referenced_locally
		placeholder ? never : fetchInstallationDomains(id)
	);
	const installed = $derived(item.client_id != null);
	const pending = $derived(item.approved == null);
	const reviewUrl = $derived(`/approve?id=${encodeURIComponent(id)}`);
	const created = $derived(date(item.created_at));
	const approved = $derived(date(item.approved_at));
	const expires = $derived(date(item.expires_at));
	// Core refuses deletion while any domain remains; its first page tells whether one does.
	const hasDomains = $derived(domains.items.length > 0);
	let confirming = $state(false);

	// A reloaded installation, such as after Refresh, reloads its domains as well.
	$effect(() => {
		void item;
		untrack(() => {
			if (domains.settled) void domains.load();
		});
	});

	const remove = new Action(async () => {
		try {
			result(
				await api.DELETE('/web/installations/{id}', { params: { path: { id }, header: csrf } })
			);
		} catch (e) {
			// The server can observe a connection or a domain after this drawer was loaded.
			if (e instanceof ApiError && e.status === 409) await invalidate('app:installation');
			throw e;
		}
		const installations = dashboardLists(session.user!.id).installations;
		installations.items = installations.items.filter((entry) => entry.id !== id);
		await closeDetail();
	});
</script>

<ErrorMessage error={remove.error} variant="banner" />
<DetailList busy={loading || remove.busy}>
	<DetailItem label="Status"><StatusBadge {...installationStatus(item)} /></DetailItem>
	{#if installed}<DetailItem label="Connection"
			><StatusBadge {...connectionStatus(item)} /></DetailItem
		>{/if}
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
{#if installed}<div class="settings-stack installed">
		<Card
			title="Domains"
			list={domains}
			empty="No domains"
			placeholder={placeholderRows.domains}
			wide
		>
			{#snippet row(domain)}
				<ListRow href={`/domains/${encodeURIComponent(domain.id)}`} title={domain.hostname}>
					{#snippet trailing()}<StatusBadge {...domainStatus(domain)} />{/snippet}
				</ListRow>
			{/snippet}
		</Card>
		<section class="panel settings-card" aria-labelledby={headingId}>
			<h2 id={headingId}>Delete installation</h2>
			{#if item.used_by_core}<p class="field-hint">
					Core uses this installation, so it cannot be deleted.
				</p>
			{:else}
				{#if item.connected}<p class="field-hint">Stop its Edge or Devkit to delete it.</p>{/if}
				{#if hasDomains}<p class="field-hint">
						Delete its domains first: open each domain above and delete it.
					</p>{/if}
				<div class="actions">
					<BusyButton
						class="danger"
						busy={remove.busy}
						disabled={item.connected ||
							hasDomains ||
							!domains.settled ||
							domains.loading ||
							loading}
						label="Delete installation"
						busyLabel="Deleting…"
						onclick={() => (confirming = true)}
					/>
				</div>
			{/if}
		</section>
	</div>{/if}
{#if confirming}<ConfirmDialog
		title="Delete installation"
		label="Delete"
		danger
		onconfirm={() => remove.run()}
		onclose={() => (confirming = false)}
		>Delete {item.name ?? 'this installation'}? It can no longer connect, and its Cloudflare tunnel
		is deleted. This cannot be undone.</ConfirmDialog
	>{/if}

<style>
	.installed {
		margin-top: 16px;
	}
</style>
