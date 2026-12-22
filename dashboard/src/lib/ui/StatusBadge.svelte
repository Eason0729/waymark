<script lang="ts">
	import type { Tone } from '#lib/utils/format.js';

	let { label, tone = 'neutral' }: { label: string; tone?: Tone } = $props();

	const tones: Record<Tone, string> = {
		neutral: 'bg-muted text-muted-foreground',
		positive: 'bg-success-soft text-success font-medium',
		pending: 'bg-primary-soft text-primary-text font-medium'
	};
</script>

<span
	class={[
		'inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-xs whitespace-nowrap',
		tones[tone]
	]}
>
	{label}
</span>
