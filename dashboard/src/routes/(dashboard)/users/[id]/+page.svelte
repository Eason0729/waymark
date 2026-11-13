<script lang="ts">
	import { closeDetail } from '#lib/dashboard.svelte.js';
	import { StreamedDetail } from '#lib/detail.svelte.js';
	import { placeholderSecurity, placeholderUser } from '#lib/placeholder.js';
	import Dialog from '#lib/Dialog.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import UserDetail from './UserDetail.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const view = new StreamedDetail(() => data.detail);
	const value = $derived(view.detail?.value);
	const title = $derived(value?.user.name ?? 'User');
</script>

<svelte:head><title>{title} · Waymark</title></svelte:head>
<Dialog {title} onclose={closeDetail}>
	<ErrorMessage error={view.detail?.error ?? ''} variant="banner" />
	<!-- Until the first detail arrives, placeholder values keep the drawer's layout. -->
	{#if value}{#key value.user.id}<UserDetail
				user={value.user}
				security={value.security}
				lastAdministrator={value.lastAdministrator}
			/>{/key}
	{:else if !view.detail}<div class="loading" inert aria-hidden="true">
			<UserDetail user={placeholderUser} security={placeholderSecurity} placeholder />
		</div>{/if}
</Dialog>
