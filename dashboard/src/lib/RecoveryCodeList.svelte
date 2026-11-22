<script lang="ts">
	import type { RecoveryCodes } from './api';

	type RecoveryCode = RecoveryCodes['codes'][number];
	let { codes, onsaved }: { codes: RecoveryCode[]; onsaved: () => void } = $props();
	function text(item: RecoveryCode): string {
		return item.used ? 'Already used' : (item.code ?? '');
	}
</script>

<section class="panel settings-card" aria-labelledby="recovery-title">
	<h2 id="recovery-title">Save your recovery codes</h2>
	<p class="muted">Shown once. Each code works once.</p>
	<ul class="recovery-codes">
		{#each codes as item, index (item.code ?? index)}<li><code>{text(item)}</code></li>{/each}
	</ul>
	<button class="secondary" onclick={onsaved}>I saved my codes</button>
</section>

<style>
	ul {
		list-style: none;
		padding: 0;
		display: grid;
		gap: 8px;
		font-size: 13px;
	}
	code {
		overflow-wrap: anywhere;
	}
</style>
