<script lang="ts">
	import type { Snippet } from 'svelte';
	import { Check, Copy } from '@lucide/svelte';

	let {
		label,
		mono = false,
		copy,
		expand = false,
		children
	}: {
		label: string;
		mono?: boolean;
		/** Clicking the value copies this text, such as the full value or a URL built from it. */
		copy?: string;
		/** Truncate the value to one line; clicking it shows the full value. */
		expand?: boolean;
		children: Snippet;
	} = $props();
	let expanded = $state(false);
	let copied = $state(false);
	let timer: ReturnType<typeof setTimeout> | undefined;
	$effect(() => () => clearTimeout(timer));
	async function copyValue(text: string) {
		try {
			await navigator.clipboard.writeText(text);
		} catch {
			return;
		}
		copied = true;
		clearTimeout(timer);
		timer = setTimeout(() => (copied = false), 1500);
	}

	const singleLine = $derived(copy !== undefined || (expand && !expanded));
	const actionButton =
		'-mx-1.5 -my-0.5 inline-flex min-h-0 max-w-[calc(100%+12px)] min-w-0 cursor-pointer items-center gap-1.5 rounded-md border-0 bg-transparent px-1.5 py-0.5 font-[inherit] text-inherit hover:bg-interactive-hover active:bg-interactive-hover';
</script>

<div
	class="flex items-baseline justify-between gap-x-6 border-b border-border py-3 last:border-0 max-md:gap-x-3"
>
	<dt class="flex-none text-muted-foreground">{label}</dt>
	<dd
		class={[
			'm-0 ml-auto min-w-0 text-right [overflow-wrap:anywhere]',
			mono && 'font-mono text-xs max-md:text-[11px]',
			singleLine && 'flex max-w-full justify-end whitespace-nowrap'
		]}
	>
		{#if expand}
			<button
				type="button"
				class={[actionButton, expanded ? 'text-left' : 'text-right']}
				aria-expanded={expanded}
				onclick={() => (expanded = !expanded)}
			>
				<span class={['value', singleLine && 'min-w-0 overflow-hidden text-ellipsis']}>
					{@render children()}
				</span>
			</button>
		{:else if copy !== undefined}
			<button type="button" class={actionButton} title={copy} onclick={() => copyValue(copy)}>
				<span class="value min-w-0 overflow-hidden text-ellipsis">{@render children()}</span>
				{#if copied}
					<Check size={14} class="flex-none text-muted-foreground" aria-hidden="true" />
				{:else}
					<Copy size={14} class="flex-none text-muted-foreground" aria-hidden="true" />
				{/if}
			</button>
			<span class="sr-only" role="status">{copied ? 'Copied' : ''}</span>
		{:else}
			<span class="value">{@render children()}</span>
		{/if}
	</dd>
</div>
