<script lang="ts">
	import type { Snippet } from 'svelte';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { handleError } from '#lib/errors.js';
	import { currentUser, session } from '#lib/session.svelte.js';
	import { createDashboardLists } from '#lib/dashboard.js';
	import InstallationsCard from '#lib/cards/InstallationsCard.svelte';
	import DomainsCard from '#lib/cards/DomainsCard.svelte';
	import UsersCard from '#lib/cards/UsersCard.svelte';
	import ApprovalsCard from '#lib/cards/ApprovalsCard.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	let { children }: { children: Snippet } = $props();
	let error = $state('');
	const lists = createDashboardLists();
	// A known administrator renders at once; the check below only confirms it.
	const admin = $derived(session.user?.admin ?? false);
	onMount(() => {
		void (async () => {
			try {
				if (!(await currentUser()).admin) await goto('/account', { replaceState: true });
			} catch (e) {
				error = await handleError(e);
			}
		})();
	});
</script>

<section class="workspace">
	<h1 class="sr-only">Dashboard</h1>
	<ErrorMessage {error} variant="banner" />
	{#if admin}<div class="card-grid">
			<InstallationsCard list={lists.installations} />
			<DomainsCard list={lists.domains} installations={lists.installations} />
			<UsersCard list={lists.users} />
			<ApprovalsCard list={lists.approvals} />
		</div>
	{:else if !error}<p class="loading">Loading…</p>{/if}
</section>
{#if admin}{@render children()}{/if}

<style>
	.card-grid {
		/* Auto rows share the spare height evenly; taller content scrolls the page. */
		flex: 1;
		display: grid;
		gap: 16px;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 28rem), 1fr));
	}
</style>
