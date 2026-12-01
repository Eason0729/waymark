<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { errorMessage } from '#lib/api/errors.js';
	import { domainsQuery, installationsQuery } from '#lib/api/queries.js';
	import { domainStatus } from '#lib/utils/format.js';
	import Card from '#lib/ui/Card.svelte';
	import ListRow from '#lib/ui/ListRow.svelte';
	import StatusBadge from '#lib/ui/StatusBadge.svelte';

	const domains = createQuery(() => domainsQuery());
	const installations = createQuery(() => installationsQuery());

	function installationName(id: string): string {
		return installations.data?.find((item) => item.id === id)?.name ?? id;
	}
</script>

<Card
	title="Domains"
	items={domains.data}
	fetching={domains.isFetching}
	onrefresh={() => void domains.refetch()}
	error={errorMessage(domains.error)}
	empty="No domains"
>
	{#snippet row(item)}
		<ListRow
			href={`/domains/${encodeURIComponent(item.id)}`}
			title={item.hostname}
			detail={installationName(item.client_id)}
		>
			{#snippet trailing()}
				<StatusBadge {...domainStatus(item)} />
			{/snippet}
		</ListRow>
	{/snippet}
</Card>
