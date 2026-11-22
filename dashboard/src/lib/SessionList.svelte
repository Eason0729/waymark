<script lang="ts">
	import { api, csrf, result, type Session } from './api';
	import { Action } from './action.svelte';
	import { date } from './format';
	import { Loaded } from './loaded.svelte';
	import { currentUser } from './session.svelte';
	import BusyButton from './BusyButton.svelte';
	import Card from './Card.svelte';
	import ConfirmDialog from './ConfirmDialog.svelte';
	import ListRow from './ListRow.svelte';
	import StatusBadge from './StatusBadge.svelte';

	// The list belongs to one user; the caller creates a new instance for another user.
	let { userId }: { userId?: string } = $props();
	/** Unrevoked sessions of `userId`, or of the signed-in user. */
	const list = new Loaded(async () => {
		const query = userId ? { user_id: userId } : {};
		const sessions = result(await api.GET('/web/sessions', { params: { query } }));
		return sessions.filter((item) => !item.revoked);
	});
	/** The session awaiting confirmation. */
	let confirming = $state<string | null>(null);
	const revoke = new Action<string>(async (id) => {
		result(
			await api.DELETE('/web/sessions/{session_id}', {
				params: { path: { session_id: id }, header: csrf }
			})
		);
		await currentUser();
		await list.load();
	});
	function expired(item: Session): boolean {
		return new Date(item.expires_at).getTime() <= Date.now();
	}
</script>

<Card title="Sessions" {list} empty="No sessions" error={revoke.error} busy={revoke.busy} wide>
	{#snippet row(item)}
		<ListRow title={item.id} mono detail={`${date(item.created_at)} → ${date(item.expires_at)}`}>
			{#snippet trailing()}
				{#if expired(item)}<StatusBadge label="Expired" />
				{:else}<BusyButton
						class="secondary small"
						aria-label="Revoke session"
						busy={revoke.busyWith(item.id)}
						disabled={revoke.busy || list.loading}
						label="Revoke"
						busyLabel="Revoking…"
						onclick={() => (confirming = item.id)}
					/>{/if}
			{/snippet}
		</ListRow>
	{/snippet}
</Card>
{#if confirming}{@const id = confirming}<ConfirmDialog
		title="Revoke session"
		label="Revoke"
		danger
		onconfirm={() => revoke.run(id)}
		onclose={() => (confirming = null)}
		>If it is yours, you will need to sign in again.</ConfirmDialog
	>{/if}
