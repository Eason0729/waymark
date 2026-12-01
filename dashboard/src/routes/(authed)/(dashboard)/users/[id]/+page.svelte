<script lang="ts">
	import { goto } from '$app/navigation';
	import { createQuery } from '@tanstack/svelte-query';
	import { errorMessage } from '#lib/api/errors.js';
	import { securityQuery, userQuery, usersQuery } from '#lib/api/queries.js';
	import Dialog from '#lib/ui/Dialog.svelte';
	import ErrorMessage from '#lib/ui/ErrorMessage.svelte';
	import { loadingClass } from '#lib/ui/styles.js';
	import UserDetail from './UserDetail.svelte';
	import type { PageProps } from './$types';

	let { params }: PageProps = $props();
	const user = createQuery(() => userQuery(params.id));
	const security = createQuery(() => securityQuery());
	const users = createQuery(() => usersQuery());

	const lastAdministrator = $derived.by(() => {
		const u = user.data;
		const list = users.data;
		if (!u || !list) return false;
		// Core keeps at least one enabled administrator.
		const administrators = list.filter((item) => item.admin && !item.disabled).length;
		return u.admin && !u.disabled && administrators <= 1;
	});

	const loadError = $derived(user.error ?? security.error ?? users.error);
	const title = $derived(user.data?.name ?? 'User');
</script>

<svelte:head><title>{title} · Waymark</title></svelte:head>
<Dialog {title} onclose={() => void goto('/')}>
	<ErrorMessage error={errorMessage(loadError)} variant="banner" />
	{#if user.data && security.data}
		{#key user.data.id}
			<UserDetail user={user.data} security={security.data} {lastAdministrator} />
		{/key}
	{:else if !loadError}
		<p class={loadingClass}>Loading…</p>
	{/if}
</Dialog>
