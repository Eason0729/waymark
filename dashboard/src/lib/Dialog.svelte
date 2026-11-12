<script lang="ts">
	import type { Snippet } from 'svelte';
	import { onMount } from 'svelte';
	import { fade, fly, scale } from 'svelte/transition';
	import { X } from '@lucide/svelte';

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
</script>

<dialog
	bind:this={dialog}
	class="dialog {placement}"
	aria-labelledby={id}
	oncancel={(event) => {
		event.preventDefault();
		onclose();
	}}
>
	<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
	<div class="dialog-backdrop" transition:backdrop|global onclick={onclose}></div>
	<section class="dialog-panel" transition:panel|global>
		<header class="dialog-header">
			<h2 {id}>{title}</h2>
			{@render actions?.()}
			<button class="icon-button" aria-label="Close" title="Close" onclick={onclose}
				><X size={18} /></button
			>
		</header>
		<div class="dialog-body">{@render children()}</div>
	</section>
</dialog>

<style>
	/* The scrollbar's space stays reserved so hiding it does not shift the page. */
	:global(:root:has(dialog.dialog[open])) {
		overflow: hidden;
		scrollbar-gutter: stable;
	}
	.dialog {
		position: fixed;
		inset: 0;
		width: 100%;
		height: 100%;
		max-width: none;
		max-height: none;
		margin: 0;
		padding: 0;
		border: 0;
		background: transparent;
		color: var(--foreground);
		overflow: hidden;
	}
	.dialog::backdrop {
		background: transparent;
	}
	.dialog-backdrop {
		position: absolute;
		inset: 0;
		background: rgb(0 0 0 / 0.5);
	}
	.dialog-panel {
		position: absolute;
		display: flex;
		flex-direction: column;
		background: var(--background);
		box-shadow: 0 24px 64px rgb(0 0 0 / 0.3);
	}
	.right .dialog-panel {
		top: 0;
		right: 0;
		bottom: 0;
		width: min(100%, 30rem);
		border-left: 1px solid var(--border);
	}
	.center .dialog-panel {
		top: 50%;
		left: 50%;
		translate: -50% -50%;
		width: min(100% - 32px, 26rem);
		max-height: calc(100% - 32px);
		border: 1px solid var(--border);
		border-radius: 12px;
	}
	.dialog-header {
		display: flex;
		align-items: center;
		gap: 8px;
		padding: 16px 16px 16px 24px;
		border-bottom: 1px solid var(--border);
	}
	h2 {
		margin: 0 auto 0 0;
		font-size: 16px;
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.dialog-body {
		flex: 1;
		overflow-y: auto;
		padding: 24px;
	}
	@media (max-width: 760px) {
		.dialog-body {
			padding: 16px;
		}
	}
</style>
