<script lang="ts">
	import { untrack } from 'svelte';
	import { createMutation, createQuery } from '@tanstack/svelte-query';
	import { api, ApiError, csrf, result } from '#lib/api/client.js';
	import { errorMessage, message } from '#lib/api/errors.js';
	import { oauthConsentQuery } from '#lib/api/queries.js';
	import { date } from '#lib/utils/format.js';
	import Button from '#lib/ui/Button.svelte';
	import DetailItem from '#lib/ui/DetailItem.svelte';
	import DetailList from '#lib/ui/DetailList.svelte';
	import ErrorMessage from '#lib/ui/ErrorMessage.svelte';
	import {
		actionsClass,
		approvalCardClass,
		approvalShellClass,
		loadingClass,
		mutedClass
	} from '#lib/ui/styles.js';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const id = $derived(data.id);

	const query = createQuery(() => ({
		...oauthConsentQuery(id ?? ''),
		enabled: !!id
	}));

	// An uncertain response must be retried with the same decision.
	let choice = $state<boolean | null>(null);

	const decide = createMutation(() => ({
		mutationFn: async (approve: boolean) => {
			if (!id) return;
			choice = approve;
			const decision = result(
				await api.POST('/web/oauth/consents/{id}/decision', {
					params: { path: { id }, header: csrf },
					body: { approve }
				})
			);
			window.location.assign(decision.redirect_url);
		}
	}));

	$effect(() => {
		void id;
		untrack(() => {
			choice = null;
			decide.reset();
		});
	});

	$effect(() => {
		const redirectUrl = query.data?.redirect_url;
		if (redirectUrl) window.location.assign(redirectUrl);
	});

	const consent = $derived(query.data?.redirect_url ? null : (query.data ?? null));
	const missingError = $derived(id ? '' : message(new ApiError(404, 'oauth_consent_unknown')));
	const loading = $derived((!!id && query.isPending) || !!query.data?.redirect_url);
	const error = $derived(missingError || errorMessage(decide.error ?? query.error));
	const approveLabel = $derived(choice === true ? 'Retry approval' : 'Approve');
	const denyLabel = $derived(choice === false ? 'Retry denial' : 'Deny');
</script>

<svelte:head><title>Approve MCP access · Waymark</title></svelte:head>
<main id="main">
	<section class={approvalShellClass}>
		<div class={approvalCardClass} aria-busy={loading}>
			<h1 class="m-0 mb-3 text-2xl leading-[1.2] font-semibold tracking-[-0.5px]">
				Approve access
			</h1>
			{#if consent?.approved != null}
				<p>Access was {consent.approved ? 'approved' : 'denied'}.</p>
			{:else if consent}
				<p>
					<strong>{consent.client_name}</strong> is requesting MCP access as
					<strong>{data.user.name}</strong>.
				</p>
				<DetailList>
					<DetailItem label="Client ID" mono expand>{consent.client_id}</DetailItem>
					<DetailItem label="Label" mono>{consent.label}</DetailItem>
					<DetailItem label="Return address" mono expand>{consent.redirect_uri}</DetailItem>
					<DetailItem label="Request expires">{date(consent.expires_at)}</DetailItem>
				</DetailList>
				<p class={mutedClass}>Covers all MCP operations under this label.</p>
				<div class={actionsClass}>
					<Button
						variant="primary"
						busy={decide.isPending && decide.variables === true}
						busyLabel="Saving…"
						disabled={decide.isPending || choice === false}
						onclick={() => decide.mutate(true)}
					>
						{approveLabel}
					</Button>
					<Button
						variant="secondary"
						busy={decide.isPending && decide.variables === false}
						busyLabel="Saving…"
						disabled={decide.isPending || choice === true}
						onclick={() => decide.mutate(false)}
					>
						{denyLabel}
					</Button>
				</div>
			{:else if loading}
				<p class="{loadingClass} mt-4">Loading…</p>
			{/if}
			<ErrorMessage {error} />
		</div>
	</section>
</main>
