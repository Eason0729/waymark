<script lang="ts">
	import type { Snippet } from 'svelte';

	let {
		error,
		variant = 'inline',
		compact = false,
		children
	}: {
		error: string;
		/** `inline` sits in a form or card; `banner` spans a page or drawer. */
		variant?: 'inline' | 'banner';
		compact?: boolean;
		/** A follow-up action, such as a retry button. */
		children?: Snippet;
	} = $props();
</script>

{#if error}
	<div
		class={[
			'rounded-lg bg-destructive-soft px-3.5 py-2.5 text-[13px] leading-[1.6] text-destructive',
			!compact && 'my-4',
			variant === 'banner' && 'flex items-center justify-between'
		]}
		role="alert"
	>
		{error}
		{@render children?.()}
	</div>
{/if}
