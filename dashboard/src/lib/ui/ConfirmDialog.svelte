<script lang="ts">
	import type { Snippet } from 'svelte';
	import { onMount } from 'svelte';
	import Button from './Button.svelte';
	import Dialog from './Dialog.svelte';
	import { actionsClass, mutedClass } from './styles';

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
	let cancel = $state<HTMLButtonElement | null>(null);
	// The safe choice has focus; the dialog opens on mount before this runs.
	onMount(() => cancel?.focus());
</script>

<Dialog {title} placement="center" {onclose}>
	<p class="{mutedClass} [overflow-wrap:anywhere]">{@render children()}</p>
	<div class={actionsClass}>
		<Button
			variant={danger ? 'danger' : 'primary'}
			onclick={() => {
				// Before closing: the caller may clear the subject it confirms when it closes.
				onconfirm();
				onclose();
			}}
		>
			{label}
		</Button>
		<Button variant="secondary" bind:ref={cancel} onclick={onclose}>Cancel</Button>
	</div>
</Dialog>
