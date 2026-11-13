<script lang="ts">
	import type { Snippet } from 'svelte';
	import { onMount } from 'svelte';
	import Dialog from './Dialog.svelte';

	let {
		title,
		label,
		danger = false,
		onconfirm,
		onclose,
		children
	}: {
		title: string;
		/** The confirming button, such as "Delete user". */
		label: string;
		danger?: boolean;
		/** Called once, just before the dialog closes. */
		onconfirm: () => void;
		/** Cancel, Close, Escape and the backdrop all close without confirming. */
		onclose: () => void;
		/** The consequence of confirming. */
		children: Snippet;
	} = $props();
	let cancel: HTMLButtonElement;
	// The safe choice has focus; the dialog opens on mount before this runs.
	onMount(() => cancel.focus());
</script>

<Dialog {title} placement="center" {onclose}>
	<p class="muted">{@render children()}</p>
	<div class="actions">
		<button
			class={danger ? 'danger' : 'primary'}
			onclick={() => {
				// Before closing: the caller may clear the subject it confirms when it closes.
				onconfirm();
				onclose();
			}}>{label}</button
		>
		<button class="secondary" bind:this={cancel} onclick={onclose}>Cancel</button>
	</div>
</Dialog>

<style>
	p {
		overflow-wrap: anywhere;
	}
</style>
