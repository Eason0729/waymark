<script lang="ts">
	import type { Snippet } from 'svelte';

	let {
		title,
		href,
		detail,
		mono = false,
		element = 'div',
		trailing
	}: {
		title: string;
		/** Makes the whole row a link to this address. */
		href?: string;
		/** A secondary line, such as an identifier. */
		detail?: string;
		mono?: boolean;
		/** `article` for a row that is a self-contained record. */
		element?: 'div' | 'article';
		/** Badges or buttons at the end of the row. */
		trailing?: Snippet;
	} = $props();
</script>

<svelte:element
	this={element}
	class={[
		'relative flex items-center gap-2 rounded-lg px-2 py-2.5',
		href && 'select-none hover:bg-interactive-hover active:bg-interactive-hover'
	]}
>
	<div class="min-w-0 flex-1">
		{#if href}
			<a
				class="block truncate text-sm font-medium after:absolute after:inset-0 after:rounded-lg after:content-[''] focus-visible:shadow-none focus-visible:after:shadow-[0_0_0_4px_var(--ring)]"
				{href}
			>
				{title}
			</a>
		{:else}
			<span class={['block truncate text-sm font-medium', mono && 'font-mono text-xs']}>
				{title}
			</span>
		{/if}
		{#if detail}
			<span class="mt-0.5 block truncate font-mono text-[11px] text-muted-foreground">
				{detail}
			</span>
		{/if}
	</div>
	{@render trailing?.()}
</svelte:element>
