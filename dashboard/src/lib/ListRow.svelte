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

<svelte:element this={element} class="row" class:linked={href}>
	<div class="main">
		{#if href}<a class="title link" {href}>{title}</a>
		{:else}<span class="title" class:mono>{title}</span>{/if}
		{#if detail}<span class="detail">{detail}</span>{/if}
	</div>
	{@render trailing?.()}
</svelte:element>

<style>
	.row {
		position: relative;
		display: flex;
		align-items: center;
		gap: 8px;
		padding: 10px 8px;
		border-radius: 8px;
	}
	/* A linked row is pressed and highlighted as a whole, like a button. */
	.linked {
		user-select: none;
		-webkit-user-select: none;
		-webkit-touch-callout: none;
	}
	.linked:hover,
	.linked:active {
		background: var(--interactive-hover);
	}
	.main {
		flex: 1;
		min-width: 0;
	}
	.title {
		display: block;
		font-size: 14px;
		font-weight: 500;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	/* The whole row is the link's hit area. */
	.link::after {
		content: '';
		position: absolute;
		inset: 0;
		border-radius: 8px;
	}
	.link:focus-visible {
		box-shadow: none;
	}
	.link:focus-visible::after {
		box-shadow: 0 0 0 4px var(--ring);
	}
	.detail {
		display: block;
		margin-top: 2px;
		font-family: ui-monospace, SFMono-Regular, monospace;
		color: var(--muted-foreground);
		font-size: 11px;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
</style>
