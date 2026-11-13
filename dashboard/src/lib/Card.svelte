<script lang="ts" generics="T extends { id: string }">
	import type { Snippet } from 'svelte';
	import { onMount } from 'svelte';
	import { RefreshCw } from '@lucide/svelte';
	import type { PagedList } from './paged.svelte';
	import BusyButton from './BusyButton.svelte';
	import ErrorMessage from './ErrorMessage.svelte';

	let {
		title,
		list,
		empty,
		row,
		actions,
		error = '',
		busy = false,
		wide = false,
		placeholder = []
	}: {
		title: string;
		list: PagedList<T>;
		empty: string;
		row: Snippet<[T]>;
		actions?: Snippet;
		/** The error of an action on a row; list errors are shown as well. */
		error?: string;
		/** An action on a row is running; the list does not reload meanwhile. */
		busy?: boolean;
		wide?: boolean;
		/** Rows rendered, blurred, until the first page arrives. */
		placeholder?: T[];
	} = $props();
	const id = $props.id();
	const count = $derived(list.next ? `${list.items.length}+` : `${list.items.length}`);
	// A refresh keeps showing the previous items, or the empty note.
	const firstLoad = $derived(!list.settled);
	const nothing = $derived(!list.items.length && !list.error);
	onMount(() => {
		void list.load();
	});
</script>

<section class="card" class:wide aria-labelledby={id} aria-busy={list.loading}>
	<header>
		<h2 {id}>{title}</h2>
		{#if list.items.length}<span class="count">{count}</span>{/if}
		<div class="tools">
			{@render actions?.()}
			<button
				class="icon-button"
				aria-label={`Refresh ${title}`}
				title="Refresh"
				disabled={list.loading || busy}
				onclick={() => list.load()}><RefreshCw size={16} /></button
			>
		</div>
	</header>
	<div class="body">
		<ErrorMessage error={error || list.error} />
		{#if firstLoad}<ul class="loading" inert aria-hidden="true">
				{#each placeholder as item (item.id)}<li>{@render row(item)}</li>{/each}
			</ul>
		{:else if nothing}<p class="note">{empty}</p>
		{:else}<ul>
				{#each list.items as item (item.id)}<li>{@render row(item)}</li>{/each}
			</ul>{/if}
		{#if list.next}<BusyButton
				class="quiet load-more"
				busy={list.loading}
				disabled={busy}
				label="Load more"
				busyLabel="Loading…"
				onclick={() => list.load(true)}
			/>{/if}
	</div>
</section>

<style>
	.card {
		display: flex;
		flex-direction: column;
		min-width: 0;
		background: var(--card);
		border-radius: 12px;
	}
	.wide {
		grid-column: 1 / -1;
	}
	header {
		display: flex;
		align-items: center;
		gap: 8px;
		padding: 12px 12px 8px 16px;
	}
	h2 {
		margin: 0;
		font-size: 15px;
	}
	.count {
		font-size: 12px;
		border-radius: 999px;
		color: var(--muted-foreground);
		background: var(--muted);
		padding: 2px 8px;
	}
	.tools {
		margin-left: auto;
		display: flex;
		gap: 2px;
	}
	.body {
		flex: 1;
		max-height: 32rem;
		display: flex;
		flex-direction: column;
		overflow-y: auto;
		padding: 0 8px 8px;
	}
	.body :global(.error) {
		margin: 0 8px 8px;
	}
	.note {
		color: var(--muted-foreground);
		font-size: 14px;
		padding: 24px 8px;
		margin: auto 0;
		text-align: center;
	}
	ul {
		list-style: none;
		margin: 0;
		padding: 0;
	}
	.body :global(.load-more) {
		width: 100%;
		margin-top: 4px;
	}
</style>
