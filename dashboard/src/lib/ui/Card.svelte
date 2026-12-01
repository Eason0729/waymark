<script lang="ts" generics="T extends { id: string }">
	import type { Snippet } from 'svelte';
	import { RefreshCw } from '@lucide/svelte';
	import Button from './Button.svelte';
	import ErrorMessage from './ErrorMessage.svelte';

	let {
		title,
		items,
		empty,
		row,
		actions,
		error = '',
		busy = false,
		fetching = false,
		onrefresh,
		wide = false
	}: {
		title: string;
		items: T[] | undefined;
		empty: string;
		row: Snippet<[T]>;
		actions?: Snippet;
		error?: string;
		/** An action on a row is running; the list does not reload meanwhile. */
		busy?: boolean;
		fetching?: boolean;
		onrefresh?: () => void;
		wide?: boolean;
	} = $props();
	const id = $props.id();
</script>

<section
	class={['flex min-w-0 flex-col rounded-xl bg-card', wide && 'col-span-full']}
	aria-labelledby={id}
	aria-busy={fetching}
>
	<header class="flex items-center gap-2 pt-3 pr-3 pb-2 pl-4">
		<h2 {id} class="m-0 text-[15px] font-semibold">{title}</h2>
		{#if items?.length}
			<span class="rounded-full bg-muted px-2 py-0.5 text-xs text-muted-foreground">
				{items.length}
			</span>
		{/if}
		<div class="ml-auto flex gap-0.5">
			{@render actions?.()}
			{#if onrefresh}
				<Button
					variant="icon"
					aria-label={`Refresh ${title}`}
					title="Refresh"
					disabled={fetching || busy}
					onclick={onrefresh}
				>
					<RefreshCw size={16} />
				</Button>
			{/if}
		</div>
	</header>
	<div class="flex max-h-[32rem] flex-1 flex-col overflow-y-auto px-2 pb-2">
		{#if error}
			<div class="mx-2 mb-2">
				<ErrorMessage {error} compact />
			</div>
		{/if}
		{#if !items}
			{#if !error}
				<p class="my-auto px-2 py-6 text-center text-sm text-muted-foreground">Loading…</p>
			{/if}
		{:else if !items.length}
			<p class="my-auto px-2 py-6 text-center text-sm text-muted-foreground">{empty}</p>
		{:else}
			<ul class="m-0 list-none p-0">
				{#each items as item (item.id)}
					<li>{@render row(item)}</li>
				{/each}
			</ul>
		{/if}
	</div>
</section>
