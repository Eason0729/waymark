<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { api, csrf, ApiError, date, result, type OAuthConsentDetails } from '#lib/api.js';
	import { accountError } from '#lib/accounts.js';
	import { currentUser, session } from '#lib/session.svelte.js';
	let consent = $state<OAuthConsentDetails | null>(null);
	let loading = $state(true);
	let busy = $state(false);
	let error = $state('');
	// An uncertain response must be retried with the same decision.
	let choice = $state<boolean | null>(null);
	const id = $derived(page.url.searchParams.get('id'));
	onMount(() => {
		void (async () => {
			try {
				await currentUser();
				if (!id) throw new ApiError(404, 'oauth_consent_unknown');
				consent = result(await api.GET('/web/oauth/consents/{id}', { params: { path: { id } } }));
				if (consent.redirect_url) window.location.assign(consent.redirect_url);
			} catch (e) {
				error = await accountError(e);
			} finally {
				loading = false;
			}
		})();
	});
	async function decide(approve: boolean) {
		if (!id) return;
		choice = approve;
		busy = true;
		error = '';
		try {
			const decision = result(
				await api.POST('/web/oauth/consents/{id}/decision', {
					params: { path: { id }, header: csrf },
					body: { approve }
				})
			);
			window.location.assign(decision.redirect_url);
		} catch (e) {
			error = await accountError(e);
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head><title>Approve MCP access · Waymark</title></svelte:head>
<section class="approval-shell">
	<div class="panel approval-card" aria-busy={loading}>
		<p class="eyebrow">MCP ACCESS</p>
		<h1>Approve access</h1>
		{#if loading}<p class="muted" role="status">Loading request…</p>
		{:else if consent}
			<p>
				<strong>{consent.client_name}</strong> is requesting MCP access as
				<strong>{session.user?.name}</strong>.
			</p>
			<dl class="request-details">
				<div>
					<dt>Client ID</dt>
					<dd class="mono">{consent.client_id}</dd>
				</div>
				<div>
					<dt>Service address</dt>
					<dd class="mono">{consent.service_address}</dd>
				</div>
				<div>
					<dt>Return address</dt>
					<dd class="mono">{consent.redirect_uri}</dd>
				</div>
				<div>
					<dt>Request expires</dt>
					<dd>{date(consent.expires_at)}</dd>
				</div>
			</dl>
			<p class="muted">
				This approval covers all MCP operations at this service address. The service decides which
				operations your account may use. You can revoke approval in MCP access.
			</p>
			<div class="actions">
				<button class="primary" disabled={busy || choice === false} onclick={() => decide(true)}
					>{busy && choice ? 'Saving…' : choice === true ? 'Retry approval' : 'Approve'}</button
				>
				<button class="secondary" disabled={busy || choice === true} onclick={() => decide(false)}
					>{busy && choice === false
						? 'Saving…'
						: choice === false
							? 'Retry denial'
							: 'Deny'}</button
				>
			</div>
		{/if}
		{#if error}<p class="form-error" role="alert">{error}</p>{/if}
	</div>
</section>
