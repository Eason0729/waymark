<script lang="ts">
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { LayoutDashboard, LogOut, UserRound } from '@lucide/svelte';
	import { api, csrf, result, signOut } from '#lib/api/client.js';
	import { errorMessage } from '#lib/api/errors.js';
	import { meQuery } from '#lib/api/queries.js';
	import Button from '#lib/ui/Button.svelte';
	import ErrorMessage from '#lib/ui/ErrorMessage.svelte';
	import Logo from '#lib/ui/Logo.svelte';
	import type { LayoutProps } from './$types';

	let { data, children }: LayoutProps = $props();
	const queryClient = useQueryClient();
	const me = createQuery(() => meQuery());
	const user = $derived(me.data ?? data.user);
	const accountTab = $derived(page.url.pathname.startsWith('/account'));

	const logout = createMutation(() => ({
		mutationFn: async () => {
			signOut.started = true;
			try {
				result(await api.DELETE('/web/session', { params: { header: csrf } }));
				queryClient.clear();
				await goto('/login');
			} finally {
				signOut.started = false;
			}
		}
	}));

	const navLinkBase =
		'flex items-center gap-1.5 rounded-lg px-3 py-1.5 transition-colors duration-150 max-md:size-11 max-md:justify-center max-md:p-0 max-md:[&_svg]:size-5';
	const navLinkInactive = 'text-muted-foreground hover:bg-interactive-hover hover:text-foreground';
	const navLinkActive = 'bg-primary-soft font-medium text-primary-text';
</script>

<header
	class="topbar sticky top-0 z-40 flex h-14 items-center gap-4 border-b border-border bg-card px-6 max-md:h-16 max-md:gap-2 max-md:px-3"
>
	<a class="flex items-center gap-2 text-lg font-bold" href="/" aria-label="Waymark home">
		<Logo size={28} />waymark
	</a>
	<nav class="flex items-center gap-1 text-sm" aria-label="Main navigation">
		{#if user.admin}
			<a
				href="/"
				class={[navLinkBase, !accountTab ? navLinkActive : navLinkInactive]}
				aria-label="Dashboard"
			>
				<LayoutDashboard size={16} />
				<span class="max-md:hidden">Dashboard</span>
			</a>
		{/if}
		<a
			href="/account"
			class={[navLinkBase, accountTab ? navLinkActive : navLinkInactive]}
			aria-label="Account"
		>
			<UserRound size={16} />
			<span class="max-md:hidden">Account</span>
		</a>
	</nav>
	<div class="ml-auto flex items-center gap-2 text-[13px]">
		<span class="font-mono text-muted-foreground max-md:hidden">{user.name}</span>
		<Button
			variant="quiet"
			class="max-md:size-11 max-md:justify-center max-md:p-0 max-md:[&_svg]:size-5"
			onclick={() => logout.mutate()}
			disabled={logout.isPending}
			aria-label="Sign out"
		>
			<LogOut size={16} />
			<span class="max-md:hidden">Sign out</span>
		</Button>
	</div>
</header>
<ErrorMessage error={errorMessage(logout.error)} variant="banner" />
<main id="main">
	{@render children()}
</main>
