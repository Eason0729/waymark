<script lang="ts">
	import type { Snippet } from 'svelte';
	import { Check, Copy } from '@lucide/svelte';

	let {
		label,
		mono = false,
		copy,
		children
	}: {
		label: string;
		mono?: boolean;
		/** Clicking the value copies this text, such as the full value or a URL built from it. */
		copy?: string;
		children: Snippet;
	} = $props();
	let copied = $state(false);
	let timer: ReturnType<typeof setTimeout> | undefined;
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
</script>

<div class="item">
	<dt>{label}</dt>
	<dd class:mono class:copyable={copy !== undefined}>
		{#if copy !== undefined}<button
				type="button"
				class="copy"
				title={copy}
				onclick={() => copyValue(copy)}
				><span class="value">{@render children()}</span>{#if copied}<Check
						size={14}
						aria-hidden="true"
					/>{:else}<Copy size={14} aria-hidden="true" />{/if}</button
			><span class="sr-only" role="status">{copied ? 'Copied' : ''}</span>
		{:else}<span class="value">{@render children()}</span>{/if}
	</dd>
</div>

<style>
	.item {
		display: flex;
		flex-wrap: wrap;
		column-gap: 24px;
		row-gap: 4px;
		justify-content: space-between;
		align-items: baseline;
		padding: 12px 0;
		border-bottom: 1px solid var(--border);
	}
	.item:last-child {
		border: 0;
	}
	dt {
		color: var(--muted-foreground);
		flex: none;
	}
	dd {
		min-width: 0;
		margin: 0 0 0 auto;
		text-align: right;
		overflow-wrap: anywhere;
	}
	/* A copyable value that does not fit beside its label moves to its own line, and is cut
	   short with an ellipsis if it still does not fit; it never breaks inside, such as at a
	   hyphen. Clicking copies the full value, which is also its tooltip. Other values wrap, so
	   a value to review, such as on a consent page, is shown in full. */
	.copyable {
		display: flex;
		justify-content: flex-end;
		max-width: 100%;
		white-space: nowrap;
	}
	.copyable .value {
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
	}
	.copy {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		min-width: 0;
		max-width: calc(100% + 12px);
		min-height: 0;
		margin: -2px -6px;
		padding: 2px 6px;
		border: 0;
		border-radius: 6px;
		background: transparent;
		font: inherit;
		color: inherit;
	}
	.copy :global(svg) {
		flex: none;
		color: var(--muted-foreground);
	}
	.copy:hover,
	.copy:active {
		background: var(--interactive-hover);
	}
	@media (max-width: 760px) {
		.item {
			column-gap: 12px;
		}
		.mono {
			font-size: 11px;
		}
	}
</style>
