<script lang="ts">
	import {
		api,
		ApiError,
		csrf,
		result,
		type DomainRegistration,
		type Installation
	} from '#lib/api.js';
	import { Action } from '#lib/action.svelte.js';
	import { closeDetail, dashboardLists } from '#lib/dashboard.js';
	import { connectionStatus, date, domainStatus, installationStatus } from '#lib/format.js';
	import type { Loaded } from '#lib/loaded.svelte.js';
	import BusyButton from '#lib/BusyButton.svelte';
	import Card from '#lib/Card.svelte';
	import ConfirmDialog from '#lib/ConfirmDialog.svelte';
	import DetailItem from '#lib/DetailItem.svelte';
	import DetailList from '#lib/DetailList.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import ListRow from '#lib/ListRow.svelte';
	import StatusBadge from '#lib/StatusBadge.svelte';

	let {
		installation: item,
		domains,
		loading = false,
		refresh
	}: {
		installation: Installation;
		/** The domains of this installation. */
		domains: Loaded<DomainRegistration[]>;
		/** A newer detail of this installation is loading. */
		loading?: boolean;
		/** Load the installation and its domains again. */
		refresh: () => void;
	} = $props();
	const headingId = $props.id();
	const { installations } = dashboardLists();
	const installed = $derived(item.client_id != null);
	const pending = $derived(item.approved == null);
	const reviewUrl = $derived(`/approve?id=${encodeURIComponent(item.id)}`);
	const created = $derived(date(item.created_at));
	const approved = $derived(date(item.approved_at));
	const expires = $derived(date(item.expires_at));
	// Core refuses deletion while any domain remains.
	const hasDomains = $derived(!!domains.value?.length);
	let confirming = $state<string | null>(null);

	const remove = new Action(async (force: boolean) => {
		const id = item.id;
		try {
			result(
				await api.DELETE('/web/installations/{id}', {
					params: { path: { id }, query: { force }, header: csrf }
				})
			);
		} catch (e) {
			if (!force && e instanceof ApiError && e.code === 'installation_recently_connected') {
				if (item.id === id) confirming = id;
				return;
			}
			// The server can observe a connection or a domain after this drawer was loaded.
			if (e instanceof ApiError && e.status === 409) refresh();
			throw e;
		}
		void installations.load();
		if (item.id === id) await closeDetail();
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
		<Card title="Domains" list={domains} empty="No domains" wide>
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
						disabled={item.connected || hasDomains || !domains.value || domains.loading || loading}
						label="Delete installation"
						busyLabel="Deleting…"
						onclick={() => remove.run(false)}
					/>
				</div>
			{/if}
		</section>
	</div>{/if}
{#if confirming === item.id}<ConfirmDialog
		title="Delete installation"
		label="Delete"
		danger
		onconfirm={() => remove.run(true)}
		onclose={() => (confirming = null)}
		>{item.name ?? 'This installation'} was recently connected. Deleting it removes its Cloudflare tunnel.</ConfirmDialog
	>{/if}

<style>
	.installed {
		margin-top: 16px;
	}
</style>
