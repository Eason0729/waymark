<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import {
		api,
		csrf,
		ApiError,
		date,
		loginUrl,
		message,
		result,
		type Installation
	} from '#lib/api.js';
	import { currentUser } from '#lib/session.svelte.js';
	let installation = $state<Installation | null>(null);
	let name = $state('');
	let loading = $state(true);
	let busy = $state(false);
	let error = $state('');
	let done = $state<boolean | null>(null);
	// Preserve a decision after an uncertain response; edits create a new operation.
	let attempt: { fingerprint: string; request_id: string } | undefined;
	const id = $derived(page.url.searchParams.get('id'));
	onMount(() => {
		void (async () => {
			try {
				const user = await currentUser();
				if (!user.admin) throw new ApiError(403, 'administrator_required');
				if (!id) throw new ApiError(404, 'installation_unknown');
				installation = result(
					await api.GET('/web/installations/{id}', { params: { path: { id } } })
				);
				if (installation.revoked) throw new ApiError(403, 'installation_revoked');
				if (installation.approved != null) {
					done = installation.approved;
					name = installation.name ?? '';
				}
			} catch (e) {
				installation = null;
				if (e instanceof ApiError && e.status === 401) {
					await goto(loginUrl());
					return;
				}
				error = message(e);
			} finally {
				loading = false;
			}
		})();
	});
	async function decide(approve: boolean) {
		if (!id) return;
		const trimmed = name.trim();
		if (
			approve &&
			(!trimmed || [...trimmed].length > 200 || /[\u0000-\u001f\u007f-\u009f]/u.test(trimmed))
		) {
			error = 'Enter a name of 1–200 characters without control characters.';
			return;
		}
		busy = true;
		error = '';
		const fingerprint = JSON.stringify([id, approve, approve ? trimmed : null]);
		if (attempt?.fingerprint !== fingerprint)
			attempt = { fingerprint, request_id: crypto.randomUUID() };
		try {
			result(
				await api.POST('/web/installations/{id}/decision', {
					params: { path: { id }, header: csrf },
					body: { approve, ...(approve ? { name: trimmed } : {}), request_id: attempt.request_id }
				})
			);
			name = trimmed;
			done = approve;
		} catch (e) {
			if (e instanceof ApiError && e.status === 401) {
				await goto(loginUrl());
				return;
			}
			error = message(e);
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head><title>Approve installation · Waymark</title></svelte:head>
<section class="approval-shell">
	<a class="back-link" href="/">← Installations</a>
	<div class="panel approval-card" aria-busy={loading}>
		{#if loading}<p class="muted" role="status">Loading installation request…</p>
		{:else if done !== null}
			<span class="result-icon" class:denied={!done} aria-hidden="true">{done ? '✓' : '×'}</span>
			<p class="eyebrow">DECISION SAVED</p>
			<h1>Installation {done ? 'approved' : 'denied'}</h1>
			<p class="muted">
				{done
					? `${name || 'This installation'} can now complete its setup.`
					: 'This client cannot complete its setup with this request.'}
			</p>
			<a class="button secondary" href="/">View installations <span aria-hidden="true">↗</span></a>
		{:else}
			<p class="eyebrow">CLIENT INSTALLATION</p>
			<h1>Connect an installation</h1>
			<p class="muted">
				Approve only a setup you started. Give it a name you’ll recognize in your dashboard.
			</p>
			{#if installation}<dl class="request-details">
					<div>
						<dt>Request</dt>
						<dd class="mono">{installation.id}</dd>
					</div>
					<div>
						<dt>Expires</dt>
						<dd>{date(installation.expires_at)}</dd>
					</div>
				</dl>
				<form
					onsubmit={(event) => {
						event.preventDefault();
						void decide(true);
					}}
				>
					<label for="installation-name">Installation name</label><input
						id="installation-name"
						name="name"
						bind:value={name}
						placeholder="e.g. Development laptop"
						required
						disabled={busy}
					/>
					<p class="field-hint">Up to 200 characters.</p>
					{#if error}<p class="form-error" role="alert">{error}</p>{/if}
					<div class="actions">
						<button class="primary" type="submit" disabled={busy}
							>{busy ? 'Saving…' : 'Approve installation'} <span aria-hidden="true">↗</span></button
						><button class="secondary" type="button" disabled={busy} onclick={() => decide(false)}
							>Deny</button
						>
					</div>
				</form>
			{:else if error}<p class="form-error" role="alert">{error}</p>{/if}
		{/if}
	</div>
</section>
