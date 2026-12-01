<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { errorMessage } from '#lib/api/errors.js';
	import { installationsQuery } from '#lib/api/queries.js';
	import { installationStatus } from '#lib/utils/format.js';
	import Card from '#lib/ui/Card.svelte';
	import ListRow from '#lib/ui/ListRow.svelte';
	import StatusBadge from '#lib/ui/StatusBadge.svelte';

	const installations = createQuery(() => installationsQuery());
</script>

<Card
	title="Installations"
	items={installations.data}
	fetching={installations.isFetching}
	onrefresh={() => void installations.refetch()}
	error={errorMessage(installations.error)}
	empty="No installations"
>
	{#snippet row(item)}
		<ListRow
			href={`/installations/${encodeURIComponent(item.id)}`}
			title={item.name ?? 'Unnamed'}
			detail={item.id}
		>
			{#snippet trailing()}
				<StatusBadge {...installationStatus(item)} />
			{/snippet}
		</ListRow>
	{/snippet}
</Card>
