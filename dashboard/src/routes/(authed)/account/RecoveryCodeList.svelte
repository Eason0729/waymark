<script lang="ts">
	import type { RecoveryCodes } from '#lib/api/client.js';
	import Button from '#lib/ui/Button.svelte';
	import { heading2Class, mutedClass, settingsCardClass } from '#lib/ui/styles.js';

	type RecoveryCode = RecoveryCodes['codes'][number];
	let { codes, onsaved }: { codes: RecoveryCode[]; onsaved: () => void } = $props();

	function text(item: RecoveryCode): string {
		return item.used ? 'Already used' : (item.code ?? '');
	}
</script>

<section class={settingsCardClass} aria-labelledby="recovery-title">
	<h2 id="recovery-title" class={heading2Class}>Save your recovery codes</h2>
	<p class={mutedClass}>Shown once. Each code works once.</p>
	<ul class="recovery-codes my-4 grid list-none gap-2 p-0 text-[13px]">
		{#each codes as item, index (item.code ?? index)}
			<li><code class="[overflow-wrap:anywhere]">{text(item)}</code></li>
		{/each}
	</ul>
	<Button variant="secondary" onclick={onsaved}>I saved my codes</Button>
</section>
