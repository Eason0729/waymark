<script lang="ts">
	import type { Snippet } from 'svelte';
	import type { HTMLButtonAttributes } from 'svelte/elements';
	import { buttonClasses, type ButtonSize, type ButtonVariant } from './styles';

	let {
		variant = 'secondary',
		size = 'md',
		busy = false,
		busyLabel,
		disabled = false,
		type = 'button',
		class: className = '',
		ref = $bindable<HTMLButtonElement | null>(null),
		children,
		...attributes
	}: HTMLButtonAttributes & {
		variant?: ButtonVariant;
		size?: ButtonSize;
		busy?: boolean;
		busyLabel?: string;
		class?: string;
		ref?: HTMLButtonElement | null;
		children?: Snippet;
	} = $props();
</script>

<button
	bind:this={ref}
	{type}
	{...attributes}
	class={buttonClasses(variant, size, className)}
	disabled={disabled || busy}
>
	{#if busy && busyLabel}{busyLabel}{:else}{@render children?.()}{/if}
</button>
