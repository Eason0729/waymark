<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { api, ApiError, csrf, result, type Installation } from '#lib/api.js';
	import { Action } from '#lib/action.svelte.js';
	import { date } from '#lib/format.js';
	import { currentUser } from '#lib/session.svelte.js';
	import BusyButton from '#lib/BusyButton.svelte';
	import DetailItem from '#lib/DetailItem.svelte';
	import DetailList from '#lib/DetailList.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import { placeholderInstallation } from '#lib/placeholder.js';

	let installation = $state<Installation | null>(null);
	let name = $state('');
	/** The decision on this request, once made. */
	let done = $state<boolean | null>(null);
	const id = $derived(page.url.searchParams.get('id'));
	const load = new Action(async () => {
		const user = await currentUser();
		if (!user.admin) throw new ApiError(403, 'administrator_required');
		if (!id) throw new ApiError(404, 'installation_unknown');
		const value = result(await api.GET('/web/installations/{id}', { params: { path: { id } } }));
		if (value.revoked) throw new ApiError(403, 'installation_revoked');
		installation = value;
		if (value.approved != null) {
			done = value.approved;
			name = value.name ?? '';
		}
	});
	const decide = new Action<boolean>(async (approve) => {
		if (!id) return;
		const trimmed = name.trim();
		if (approve && !validName(trimmed)) throw new ApiError(400, 'installation_name_invalid');
		result(
			await api.POST('/web/installations/{id}/decision', {
				params: { path: { id }, header: csrf },
				body: { approve, ...(approve ? { name: trimmed } : {}) }
			})
		);
		name = trimmed;
		done = approve;
	});
	const loading = $derived(load.busy || (!installation && !load.error));
	// Placeholder values keep the card's layout, blurred, until the request arrives.
	const shown = $derived(installation ?? (loading ? placeholderInstallation : null));
	const error = $derived(decide.error || load.error);
	const outcome = $derived(
		done ? { icon: '✓', text: 'Installation approved' } : { icon: '×', text: 'Installation denied' }
	);
	function validName(value: string): boolean {
		return !!value && [...value].length <= 200 && !/[\u0000-\u001f\u007f-\u009f]/u.test(value);
	}
	onMount(() => {
		void load.run();
	});
</script>

<svelte:head><title>Approve installation · Waymark</title></svelte:head>
<section class="approval-shell">
	<a class="back-link" href="/">← Dashboard</a>
	<div class="panel approval-card" aria-busy={loading}>
		{#if done !== null}
			<span class="result-icon" class:denied={!done} aria-hidden="true">{outcome.icon}</span>
			<h1>{outcome.text}</h1>
			<a class="button secondary" href="/">Dashboard</a>
		{:else}
			<h1>Connect an installation</h1>
			<p class="muted">Approve only a setup you started.</p>
			{#if shown}<div class:loading inert={loading} aria-hidden={loading}>
					<DetailList>
						<DetailItem label="Request" mono>{shown.id}</DetailItem>
						<DetailItem label="Expires">{date(shown.expires_at)}</DetailItem>
					</DetailList>
					<form
						onsubmit={(event) => {
							event.preventDefault();
							void decide.run(true);
						}}
					>
						<label for="installation-name">Installation name</label><input
							id="installation-name"
							name="name"
							bind:value={name}
							placeholder="e.g. Development laptop"
							required
							disabled={decide.busy}
						/>
						<ErrorMessage {error} />
						<div class="actions">
							<BusyButton
								class="primary"
								type="submit"
								busy={decide.busy}
								label="Approve installation"
								busyLabel="Saving…"
							/><button
								class="secondary"
								type="button"
								disabled={decide.busy}
								onclick={() => decide.run(false)}>Deny</button
							>
						</div>
					</form>
				</div>
			{:else}<ErrorMessage {error} />{/if}
		{/if}
	</div>
</section>

<style>
	.back-link {
		font-size: 13px;
		color: var(--muted-foreground);
		display: inline-block;
		margin-bottom: 16px;
	}
	.back-link:hover {
		color: var(--primary);
	}
	.result-icon {
		width: 44px;
		height: 44px;
		background: var(--success-soft);
		color: var(--success);
		border-radius: 50%;
		display: grid;
		place-items: center;
		font-size: 22px;
		margin-bottom: 20px;
	}
	.result-icon.denied {
		background: var(--destructive-soft);
		color: var(--destructive);
	}
</style>
