<script lang="ts">
	import type { Snippet } from 'svelte';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { handleError } from '#lib/errors.js';
	import { currentUser, session } from '#lib/session.svelte.js';
	import { dashboardLists } from '#lib/dashboard.svelte.js';
	import InstallationsCard from '#lib/cards/InstallationsCard.svelte';
	import DomainsCard from '#lib/cards/DomainsCard.svelte';
	import UsersCard from '#lib/cards/UsersCard.svelte';
	import ApprovalsCard from '#lib/cards/ApprovalsCard.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	let { children }: { children: Snippet } = $props();
	let error = $state('');
	// A known user renders at once; the check below only confirms it.
	const lists = $derived(session.user?.admin ? dashboardLists(session.user.id) : null);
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
	{#if lists}<div class="card-grid">
			<InstallationsCard list={lists.installations} />
			<DomainsCard list={lists.domains} installationNames={lists.installationNames} />
			<UsersCard list={lists.users} />
			<ApprovalsCard list={lists.approvals} />
		</div>{/if}
</section>
{#if lists}{@render children()}{/if}

<style>
	.card-grid {
		/* Auto rows share the spare height evenly; taller content scrolls the page. */
		flex: 1;
		display: grid;
		gap: 16px;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 28rem), 1fr));
	}
</style>
