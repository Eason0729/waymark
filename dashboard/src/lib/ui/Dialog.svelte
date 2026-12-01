<script lang="ts">
	import type { Snippet } from 'svelte';
	import { onMount } from 'svelte';
	import { fade, fly, scale } from 'svelte/transition';
	import { X } from '@lucide/svelte';
	import Button from './Button.svelte';

	let {
		title,
		placement = 'right',
		onclose,
		actions,
		children
	}: {
		title: string;
		/** `right` slides a drawer in from the right edge; `center` opens a modal. */
		placement?: 'right' | 'center';
		onclose: () => void;
		actions?: Snippet;
		children: Snippet;
	} = $props();
	const id = $props.id();
	let dialog: HTMLDialogElement;
	// A modal dialog traps focus, closes on Escape and makes the page behind it inert.
	onMount(() => dialog.showModal());
	const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
	const backdrop = (node: Element) => fade(node, { duration: still ? 0 : 180 });
	const panel = (node: Element) =>
		placement === 'right'
			? fly(node, { x: 480, duration: still ? 0 : 220, opacity: 1 })
			: scale(node, { start: 0.96, duration: still ? 0 : 160 });

	const panelPosition = $derived(
		placement === 'right'
			? 'inset-y-0 right-0 w-[min(100%,30rem)] border-l border-border'
			: 'top-1/2 left-1/2 max-h-[calc(100%-32px)] w-[min(calc(100%-32px),26rem)] -translate-x-1/2 -translate-y-1/2 rounded-xl border border-border'
	);
</script>

<dialog
	bind:this={dialog}
	class="dialog fixed inset-0 m-0 size-full max-h-none max-w-none overflow-hidden border-0 bg-transparent p-0 text-foreground"
	aria-labelledby={id}
	oncancel={(event) => {
		event.preventDefault();
		onclose();
	}}
>
	<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
	<div class="absolute inset-0 bg-black/50" transition:backdrop|global onclick={onclose}></div>
	<section
		class={[
			'absolute flex flex-col bg-background shadow-[0_24px_64px_rgb(0_0_0/0.3)]',
			panelPosition
		]}
		transition:panel|global
	>
		<header class="flex items-center gap-2 border-b border-border py-4 pr-4 pl-6">
			<h2 {id} class="m-0 mr-auto min-w-0 text-base font-semibold [overflow-wrap:anywhere]">
				{title}
			</h2>
			{@render actions?.()}
			<Button variant="icon" aria-label="Close" title="Close" onclick={onclose}>
				<X size={18} />
			</Button>
		</header>
		<div class="dialog-body flex-1 overflow-y-auto p-6 max-md:p-4">{@render children()}</div>
	</section>
</dialog>

<style>
	:global(:root:has(dialog.dialog[open])) {
		overflow: hidden;
	}
	.dialog::backdrop {
		background: transparent;
	}
</style>
