<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { api, csrf, result, type OAuthApproval } from '#lib/api/client.js';
	import { errorMessage } from '#lib/api/errors.js';
	import { approvalsQuery, queryKeys } from '#lib/api/queries.js';
	import { date } from '#lib/utils/format.js';
	import Button from '#lib/ui/Button.svelte';
	import Card from '#lib/ui/Card.svelte';
	import ListRow from '#lib/ui/ListRow.svelte';
	import StatusBadge from '#lib/ui/StatusBadge.svelte';

	let { wide = false }: { wide?: boolean } = $props();
	const queryClient = useQueryClient();
	const approvals = createQuery(() => approvalsQuery());

	const revoke = createMutation(() => ({
		mutationFn: async (id: string) => {
			result(
				await api.DELETE('/web/oauth/approvals/{id}', {
					params: { path: { id }, header: csrf }
				})
			);
		},
		onSuccess: () => queryClient.invalidateQueries({ queryKey: queryKeys.approvals })
	}));

	function detail(item: OAuthApproval): string {
		const expiry = item.expires_at ? `expires ${date(item.expires_at)}` : 'no expiry';
		return `${item.user.name} · ${item.label} · ${expiry}`;
	}
</script>

<Card
	title="MCP access"
	items={approvals.data}
	fetching={approvals.isFetching}
	onrefresh={() => void approvals.refetch()}
	empty="No approvals"
	error={errorMessage(revoke.error ?? approvals.error)}
	busy={revoke.isPending}
	{wide}
>
	{#snippet row(item)}
		<ListRow element="article" title={item.client_name} detail={detail(item)}>
			{#snippet trailing()}
				{#if item.revoked}
					<StatusBadge label="Revoked" />
				{:else}
					<Button
						variant="secondary"
						size="sm"
						aria-label="Revoke approval"
						busy={revoke.isPending && revoke.variables === item.id}
						busyLabel="Revoking…"
						disabled={revoke.isPending || approvals.isFetching}
						onclick={() => revoke.mutate(item.id)}
					>
						Revoke
					</Button>
				{/if}
			{/snippet}
		</ListRow>
	{/snippet}
</Card>
