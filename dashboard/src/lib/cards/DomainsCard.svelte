<script lang="ts">
	import { placeholderRows } from '../placeholder';
	import type { DomainRegistration } from '../api';
	import { domainStatus } from '../format';
	import type { PagedList } from '../paged.svelte';
	import Card from '../Card.svelte';
	import ListRow from '../ListRow.svelte';
	import StatusBadge from '../StatusBadge.svelte';

	let {
		list,
		installationNames
	}: { list: PagedList<DomainRegistration>; installationNames: Record<string, string> } = $props();
</script>

<Card placeholder={placeholderRows.domains} title="Domains" {list} empty="No domains">
	{#snippet row(item)}
		<ListRow
			href={`/domains/${encodeURIComponent(item.id)}`}
			title={item.hostname}
			detail={installationNames[item.client_id] ?? item.client_id}
		>
			{#snippet trailing()}<StatusBadge {...domainStatus(item)} />{/snippet}
		</ListRow>
	{/snippet}
</Card>
