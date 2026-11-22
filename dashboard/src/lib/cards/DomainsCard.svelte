<script lang="ts">
	import type { DomainRegistration, Installation } from '../api';
	import { domainStatus } from '../format';
	import type { Loaded } from '../loaded.svelte';
	import Card from '../Card.svelte';
	import ListRow from '../ListRow.svelte';
	import StatusBadge from '../StatusBadge.svelte';

	let {
		list,
		installations
	}: { list: Loaded<DomainRegistration[]>; installations: Loaded<Installation[]> } = $props();
	function installationName(id: string): string {
		return installations.value?.find((item) => item.id === id)?.name ?? id;
	}
</script>

<Card title="Domains" {list} empty="No domains">
	{#snippet row(item)}
		<ListRow
			href={`/domains/${encodeURIComponent(item.id)}`}
			title={item.hostname}
			detail={installationName(item.client_id)}
		>
			{#snippet trailing()}<StatusBadge {...domainStatus(item)} />{/snippet}
		</ListRow>
	{/snippet}
</Card>
