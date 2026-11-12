<script lang="ts">
	import type { Snippet } from 'svelte';

	let {
		error,
		variant = 'inline',
		children
	}: {
		error: string;
		/** `inline` sits in a form or card; `banner` spans a page or drawer. */
		variant?: 'inline' | 'banner';
		/** A follow-up action, such as a retry button. */
		children?: Snippet;
	} = $props();
</script>

{#if error}<div class="error {variant}" role="alert">{error}{@render children?.()}</div>{/if}

<style>
	.error {
		color: var(--destructive);
		font-size: 13px;
		line-height: 1.6;
		background: var(--destructive-soft);
		padding: 10px 14px;
		border-radius: 8px;
		margin: 16px 0;
	}
	.banner {
		display: flex;
		align-items: center;
		justify-content: space-between;
	}
</style>
