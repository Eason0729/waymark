<script lang="ts">
	import type { Snippet } from 'svelte';
	import ApprovalsCard from '#lib/features/approvals/ApprovalsCard.svelte';
	import { workspaceClass } from '#lib/ui/styles.js';
	import DomainsCard from './DomainsCard.svelte';
	import InstallationsCard from './InstallationsCard.svelte';
	import UsersCard from './UsersCard.svelte';

	let { children }: { children: Snippet } = $props();
</script>

<section class={workspaceClass}>
	<h1 class="sr-only">Dashboard</h1>
	<div
		class="card-grid grid flex-1 [grid-template-columns:repeat(auto-fit,minmax(min(100%,28rem),1fr))] gap-4"
	>
		<InstallationsCard />
		<DomainsCard />
		<UsersCard />
		<ApprovalsCard />
	</div>
</section>
{@render children()}
