<script lang="ts">
	import { api, csrf, result, type OAuthApproval } from '../api';
	import { Action } from '../action.svelte';
	import { date } from '../format';
	import { Loaded } from '../loaded.svelte';
	import BusyButton from '../BusyButton.svelte';
	import Card from '../Card.svelte';
	import ListRow from '../ListRow.svelte';
	import StatusBadge from '../StatusBadge.svelte';

	let {
		wide = false,
		list = new Loaded(async () => result(await api.GET('/web/oauth/approvals')))
	}: { wide?: boolean; list?: Loaded<OAuthApproval[]> } = $props();
	const revoke = new Action<string>(async (id) => {
		result(
			await api.DELETE('/web/oauth/approvals/{id}', { params: { path: { id }, header: csrf } })
		);
		await list.load();
	});
	function detail(item: OAuthApproval): string {
		const expiry = item.expires_at ? `expires ${date(item.expires_at)}` : 'no expiry';
		return `${item.user.name} · ${item.label} · ${expiry}`;
	}
</script>

<Card title="MCP access" {list} empty="No approvals" error={revoke.error} busy={revoke.busy} {wide}>
	{#snippet row(item)}
		<ListRow element="article" title={item.client_name} detail={detail(item)}>
			{#snippet trailing()}
				{#if item.revoked}<StatusBadge label="Revoked" />
				{:else}<BusyButton
						class="secondary small"
						aria-label="Revoke approval"
						busy={revoke.busyWith(item.id)}
						disabled={revoke.busy || list.loading}
						label="Revoke"
						busyLabel="Revoking…"
						onclick={() => revoke.run(item.id)}
					/>{/if}
			{/snippet}
		</ListRow>
	{/snippet}
</Card>
