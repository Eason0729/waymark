<script lang="ts">
	import { closeDetail } from '#lib/dashboard.svelte.js';
	import Dialog from '#lib/Dialog.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import UserDetail from './UserDetail.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const user = $derived(data.value?.user);
	const title = $derived(user?.name ?? 'User');
</script>

<svelte:head><title>{title} · Waymark</title></svelte:head>
<Dialog {title} onclose={closeDetail}>
	<ErrorMessage error={data.error} variant="banner" />
	{#if data.value}{#key data.value.user.id}<UserDetail
				user={data.value.user}
				security={data.value.security}
				lastAdministrator={data.value.lastAdministrator}
			/>{/key}{/if}
</Dialog>
