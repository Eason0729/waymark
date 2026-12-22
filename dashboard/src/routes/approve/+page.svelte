<script lang="ts">
	import { untrack } from 'svelte';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { api, ApiError, csrf, result } from '#lib/api/client.js';
	import { errorMessage, message } from '#lib/api/errors.js';
	import { installationQuery, queryKeys } from '#lib/api/queries.js';
	import { date } from '#lib/utils/format.js';
	import Button from '#lib/ui/Button.svelte';
	import DetailItem from '#lib/ui/DetailItem.svelte';
	import DetailList from '#lib/ui/DetailList.svelte';
	import ErrorMessage from '#lib/ui/ErrorMessage.svelte';
	import {
		actionsClass,
		approvalCardClass,
		approvalShellClass,
		buttonClasses,
		inputClass,
		labelClass,
		loadingClass,
		mutedClass
	} from '#lib/ui/styles.js';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const queryClient = useQueryClient();
	const id = $derived(data.id);
	const canLoad = $derived(data.user.admin && !!id);

	const query = createQuery(() => ({
		...installationQuery(id ?? ''),
		enabled: canLoad
	}));

	let name = $state('');
	/** The decision made during this visit, before reloading. */
	let decided = $state<boolean | null>(null);

	const decide = createMutation(() => ({
		mutationFn: async (approve: boolean) => {
			if (!id) return approve;
			const trimmed = name.trim();
			if (approve && !validName(trimmed)) throw new ApiError(400, 'installation_name_invalid');
			result(
				await api.POST('/web/installations/{id}/decision', {
					params: { path: { id }, header: csrf },
					body: { approve, ...(approve ? { name: trimmed } : {}) }
				})
			);
			name = trimmed;
			return approve;
		},
		onSuccess: (approve) => {
			decided = approve;
			void queryClient.invalidateQueries({ queryKey: queryKeys.installations });
			if (id) void queryClient.invalidateQueries({ queryKey: queryKeys.installation(id) });
		}
	}));

	$effect(() => {
		void id;
		untrack(() => {
			name = '';
			decided = null;
			decide.reset();
		});
	});

	function validName(value: string): boolean {
		return !!value && [...value].length <= 200 && !/[\u0000-\u001f\u007f-\u009f]/u.test(value);
	}

	const precheckError = $derived.by(() => {
		if (!data.user.admin) return message(new ApiError(403, 'administrator_required'));
		if (!id) return message(new ApiError(404, 'installation_unknown'));
		if (query.data?.revoked) return message(new ApiError(403, 'installation_revoked'));
		return '';
	});
	const installation = $derived(precheckError ? null : (query.data ?? null));
	const decision = $derived(
		decided ?? (installation?.approved != null ? installation.approved : null)
	);
	const loading = $derived(canLoad && query.isPending && !precheckError);
	const error = $derived(precheckError || errorMessage(decide.error ?? query.error));
	const outcome = $derived(
		decision
			? { icon: '✓', text: 'Installation approved' }
			: { icon: '×', text: 'Installation denied' }
	);
</script>

<svelte:head><title>Approve installation · Waymark</title></svelte:head>
<main id="main">
	<section class={approvalShellClass}>
		<a class="mb-4 inline-block text-[13px] text-muted-foreground hover:text-primary-text" href="/">
			← Dashboard
		</a>
		<div class={approvalCardClass} aria-busy={loading}>
			{#if decision !== null}
				<span
					class={[
						'mb-5 grid size-11 place-items-center rounded-full text-[22px]',
						decision ? 'bg-success-soft text-success' : 'bg-destructive-soft text-destructive'
					]}
					aria-hidden="true"
				>
					{outcome.icon}
				</span>
				<h1 class="m-0 mb-3 text-2xl leading-[1.2] font-semibold tracking-[-0.5px]">
					{outcome.text}
				</h1>
				<a class={buttonClasses('secondary', 'md', 'mt-6')} href="/">Dashboard</a>
			{:else}
				<h1 class="m-0 mb-3 text-2xl leading-[1.2] font-semibold tracking-[-0.5px]">
					Connect an installation
				</h1>
				<p class={mutedClass}>Approve only a setup you started.</p>
				{#if installation}
					<DetailList>
						<DetailItem label="Request" mono>{installation.id}</DetailItem>
						<DetailItem label="Expires">{date(installation.expires_at)}</DetailItem>
					</DetailList>
					<form
						onsubmit={(event) => {
							event.preventDefault();
							if (!decide.isPending) decide.mutate(true);
						}}
					>
						<label for="installation-name" class={labelClass}>Installation name</label>
						<input
							id="installation-name"
							name="name"
							class={inputClass}
							bind:value={name}
							placeholder="e.g. Development laptop"
							required
							disabled={decide.isPending}
						/>
						<ErrorMessage {error} />
						<div class={actionsClass}>
							<Button variant="primary" type="submit" busy={decide.isPending} busyLabel="Saving…">
								Approve installation
							</Button>
							<Button
								variant="secondary"
								disabled={decide.isPending}
								onclick={() => decide.mutate(false)}
							>
								Deny
							</Button>
						</div>
					</form>
				{:else if loading}
					<p class="{loadingClass} mt-4">Loading…</p>
				{:else}
					<ErrorMessage {error} />
				{/if}
			{/if}
		</div>
	</section>
</main>
