<script lang="ts">
	import { placeholderRows } from '../placeholder';
	import type { Installation } from '../api';
	import { installationStatus } from '../format';
	import type { PagedList } from '../paged.svelte';
	import Card from '../Card.svelte';
	import ListRow from '../ListRow.svelte';
	import StatusBadge from '../StatusBadge.svelte';

	let { list }: { list: PagedList<Installation> } = $props();
</script>

<Card
	placeholder={placeholderRows.installations}
	title="Installations"
	{list}
	empty="No installations"
>
	{#snippet row(item)}
		<ListRow
			href={`/installations/${encodeURIComponent(item.id)}`}
			title={item.name ?? 'Unnamed'}
			detail={item.id}
		>
			{#snippet trailing()}<StatusBadge {...installationStatus(item)} />{/snippet}
		</ListRow>
	{/snippet}
</Card>
