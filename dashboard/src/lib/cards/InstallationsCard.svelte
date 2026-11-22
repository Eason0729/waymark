<script lang="ts">
	import type { Installation } from '../api';
	import { installationStatus } from '../format';
	import type { Loaded } from '../loaded.svelte';
	import Card from '../Card.svelte';
	import ListRow from '../ListRow.svelte';
	import StatusBadge from '../StatusBadge.svelte';

	let { list }: { list: Loaded<Installation[]> } = $props();
</script>

<Card title="Installations" {list} empty="No installations">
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
