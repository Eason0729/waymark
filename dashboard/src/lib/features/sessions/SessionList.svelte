<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { api, csrf, result, type Session } from '#lib/api/client.js';
	import { errorMessage } from '#lib/api/errors.js';
	import { queryKeys, sessionsQuery } from '#lib/api/queries.js';
	import { date } from '#lib/utils/format.js';
	import Button from '#lib/ui/Button.svelte';
	import Card from '#lib/ui/Card.svelte';
	import ConfirmDialog from '#lib/ui/ConfirmDialog.svelte';
	import ListRow from '#lib/ui/ListRow.svelte';
	import StatusBadge from '#lib/ui/StatusBadge.svelte';

	let { userId }: { userId?: string } = $props();
	const queryClient = useQueryClient();
	const sessions = createQuery(() => sessionsQuery(userId));
	/** The session awaiting confirmation. */
	let confirming = $state<string | null>(null);

	const revoke = createMutation(() => ({
		mutationFn: async (id: string) => {
			result(
				await api.DELETE('/web/sessions/{session_id}', {
					params: { path: { session_id: id }, header: csrf }
				})
			);
		},
		onSuccess: async () => {
			await queryClient.invalidateQueries({ queryKey: queryKeys.me });
			await queryClient.invalidateQueries({ queryKey: queryKeys.allSessions });
		}
	}));

	function expired(item: Session): boolean {
		return new Date(item.expires_at).getTime() <= Date.now();
	}
</script>

<Card
	title="Sessions"
	items={sessions.data}
	fetching={sessions.isFetching}
	onrefresh={() => void sessions.refetch()}
	empty="No sessions"
	error={errorMessage(revoke.error ?? sessions.error)}
	busy={revoke.isPending}
	wide
>
	{#snippet row(item)}
		<ListRow title={item.id} mono detail={`${date(item.created_at)} → ${date(item.expires_at)}`}>
			{#snippet trailing()}
				{#if expired(item)}
					<StatusBadge label="Expired" />
				{:else}
					<Button
						variant="secondary"
						size="sm"
						aria-label="Revoke session"
						busy={revoke.isPending && revoke.variables === item.id}
						busyLabel="Revoking…"
						disabled={revoke.isPending || sessions.isFetching}
						onclick={() => (confirming = item.id)}
					>
						Revoke
					</Button>
				{/if}
			{/snippet}
		</ListRow>
	{/snippet}
</Card>

{#if confirming}
	{@const id = confirming}
	<ConfirmDialog
		title="Revoke session"
		label="Revoke"
		danger
		onconfirm={() => revoke.mutate(id)}
		onclose={() => (confirming = null)}
	>
		If it is yours, you will need to sign in again.
	</ConfirmDialog>
{/if}
