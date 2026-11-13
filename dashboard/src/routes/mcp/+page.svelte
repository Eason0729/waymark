<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { api, ApiError, csrf, result, type OAuthConsentDetails } from '#lib/api.js';
	import { Action } from '#lib/action.svelte.js';
	import { date } from '#lib/format.js';
	import { currentUser, session } from '#lib/session.svelte.js';
	import BusyButton from '#lib/BusyButton.svelte';
	import DetailItem from '#lib/DetailItem.svelte';
	import DetailList from '#lib/DetailList.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import { placeholderConsent } from '#lib/placeholder.js';

	let consent = $state<OAuthConsentDetails | null>(null);
	// An uncertain response must be retried with the same decision.
	let choice = $state<boolean | null>(null);
	const id = $derived(page.url.searchParams.get('id'));
	const load = new Action(async () => {
		await currentUser();
		if (!id) throw new ApiError(404, 'oauth_consent_unknown');
		consent = result(await api.GET('/web/oauth/consents/{id}', { params: { path: { id } } }));
		if (consent.redirect_url) window.location.assign(consent.redirect_url);
	});
	const decide = new Action<boolean>(async (approve) => {
		if (!id) return;
		choice = approve;
		const decision = result(
			await api.POST('/web/oauth/consents/{id}/decision', {
				params: { path: { id }, header: csrf },
				body: { approve }
			})
		);
		window.location.assign(decision.redirect_url);
	});
	const loading = $derived(load.busy || (!consent && !load.error));
	// Placeholder values keep the card's layout, blurred, until the request arrives.
	const shown = $derived(consent ?? (loading ? placeholderConsent : null));
	const userName = $derived(session.user?.name ?? 'administrator');
	const error = $derived(decide.error || load.error);
	const approveLabel = $derived(choice === true ? 'Retry approval' : 'Approve');
	const denyLabel = $derived(choice === false ? 'Retry denial' : 'Deny');
	onMount(() => {
		void load.run();
	});
</script>

<svelte:head><title>Approve MCP access · Waymark</title></svelte:head>
<section class="approval-shell">
	<div class="panel approval-card" aria-busy={loading}>
		<h1>Approve access</h1>
		{#if shown}<div class:loading inert={loading} aria-hidden={loading}>
				<p>
					<strong>{shown.client_name}</strong> is requesting MCP access as
					<strong>{userName}</strong>.
				</p>
				<DetailList>
					<DetailItem label="Client ID" mono>{shown.client_id}</DetailItem>
					<DetailItem label="Label" mono>{shown.label}</DetailItem>
					<DetailItem label="Return address" mono>{shown.redirect_uri}</DetailItem>
					<DetailItem label="Request expires">{date(shown.expires_at)}</DetailItem>
				</DetailList>
				<p class="muted">Covers all MCP operations under this label.</p>
				<div class="actions">
					<BusyButton
						class="primary"
						busy={decide.busyWith(true)}
						disabled={decide.busy || choice === false}
						label={approveLabel}
						busyLabel="Saving…"
						onclick={() => decide.run(true)}
					/>
					<BusyButton
						class="secondary"
						busy={decide.busyWith(false)}
						disabled={decide.busy || choice === true}
						label={denyLabel}
						busyLabel="Saving…"
						onclick={() => decide.run(false)}
					/>
				</div>
			</div>{/if}
		<ErrorMessage {error} />
	</div>
</section>
