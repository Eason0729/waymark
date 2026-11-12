<script lang="ts">
	import type { Tone } from './format';

	let { label, tone = 'neutral' }: { label: string; tone?: Tone } = $props();
</script>

<span class="status {tone}">{label}</span>

<style>
	.status {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		font-size: 12px;
		background: var(--muted);
		color: var(--muted-foreground);
		border-radius: 999px;
		padding: 2px 8px;
		white-space: nowrap;
	}
	.positive {
		background: var(--success-soft);
		color: var(--success);
		font-weight: 500;
	}
	.pending {
		background: var(--primary-soft);
		color: var(--primary);
		font-weight: 500;
	}
</style>
