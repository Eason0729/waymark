<script lang="ts">
	import { untrack } from 'svelte';
	import { api, result } from '#lib/api.js';
	import { closeDetail } from '#lib/dashboard.js';
	import { Loaded } from '#lib/loaded.svelte.js';
	import Dialog from '#lib/Dialog.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import UserDetail from './UserDetail.svelte';
	import type { PageProps } from './$types';

	let { params }: PageProps = $props();
	const detail = new Loaded(async () => {
		const [user, security, users] = await Promise.all([
			api.GET('/web/users/{user_id}', { params: { path: { user_id: params.id } } }).then(result),
			api.GET('/web/me/security').then(result),
			api.GET('/web/users').then(result)
		]);
		// Core keeps at least one enabled administrator.
		const administrators = users.filter((item) => item.admin && !item.disabled).length;
		const lastAdministrator = user.admin && !user.disabled && administrators <= 1;
		return { user, security, lastAdministrator };
	});
	$effect(() => {
		void params.id; // Another user loads in place of this one.
		untrack(detail.load);
	});
	const value = $derived(detail.value);
	const title = $derived(value?.user.name ?? 'User');
</script>

<svelte:head><title>{title} · Waymark</title></svelte:head>
<Dialog {title} onclose={closeDetail}>
	<ErrorMessage error={detail.error} variant="banner" />
	{#if value}{#key value.user.id}<UserDetail
				user={value.user}
				security={value.security}
				lastAdministrator={value.lastAdministrator}
			/>{/key}
	{:else if !detail.error}<p class="loading">Loading…</p>{/if}
</Dialog>
