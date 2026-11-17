<script lang="ts">
	import './app.css';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { LayoutDashboard, LogOut, UserRound } from '@lucide/svelte';
	import { api, csrf, result, signOut } from '#lib/api.js';
	import { Action } from '#lib/action.svelte.js';
	import { session } from '#lib/session.svelte.js';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import Logo from '#lib/Logo.svelte';
	import type { LayoutProps } from './$types';

	let { children }: LayoutProps = $props();
	const accountTab = $derived(page.url.pathname.startsWith('/account'));
	const hideNavigation = $derived(['/login', '/mcp', '/approve'].includes(page.url.pathname));
	const logout = new Action(async () => {
		signOut.started = true;
		try {
			result(await api.DELETE('/web/session', { params: { header: csrf } }));
		} catch (e) {
			signOut.started = false;
			throw e;
		}
		session.user = null;
		await goto('/login');
	});
</script>

<svelte:head
	><meta name="referrer" content="no-referrer" /><link
		rel="icon"
		href="/favicon.svg"
	/></svelte:head
>
{#if !hideNavigation}<header class="topbar">
		<a class="brand" href="/" aria-label="Waymark home"><Logo size={28} />waymark</a>
		{#if session.user}
			<nav aria-label="Main navigation">
				{#if session.user.admin}<a href="/" class:active={!accountTab} aria-label="Dashboard"
						><LayoutDashboard size={16} /><span class="label">Dashboard</span></a
					>{/if}
				<a href="/account" class:active={accountTab} aria-label="Account"
					><UserRound size={16} /><span class="label">Account</span></a
				>
			</nav>
			<div class="account">
				<span>{session.user.name}</span><button
					class="quiet"
					onclick={() => logout.run()}
					disabled={logout.busy}
					aria-label="Sign out"><LogOut size={16} /><span class="label">Sign out</span></button
				>
			</div>
		{/if}
	</header>{/if}
<ErrorMessage error={logout.error} variant="banner" />
<main id="main">
	{@render children()}
</main>

<style>
	.topbar {
		position: sticky;
		top: 0;
		z-index: 40;
		height: 56px;
		display: flex;
		align-items: center;
		gap: 16px;
		padding: 0 24px;
		background: var(--card);
		border-bottom: 1px solid var(--border);
	}
	nav {
		display: flex;
		align-items: center;
		gap: 4px;
		font-size: 14px;
	}
	nav a {
		display: flex;
		align-items: center;
		gap: 6px;
		padding: 6px 12px;
		border-radius: 8px;
		color: var(--muted-foreground);
		transition: background 0.15s;
	}
	nav a:hover {
		background: var(--interactive-hover);
		color: var(--foreground);
	}
	nav .active,
	nav .active:hover {
		background: var(--primary-soft);
		color: var(--primary);
		font-weight: 500;
	}
	.account {
		margin-left: auto;
		display: flex;
		align-items: center;
		gap: 8px;
		font-size: 13px;
	}
	.account > span {
		font-family: ui-monospace, SFMono-Regular, monospace;
		color: var(--muted-foreground);
	}
	@media (max-width: 760px) {
		.topbar {
			height: 64px;
			gap: 8px;
			padding: 0 12px;
		}
		.label,
		.account > span {
			display: none;
		}
		nav a,
		.account button {
			width: 44px;
			height: 44px;
			padding: 0;
			justify-content: center;
		}
		nav :global(svg),
		.account button :global(svg) {
			width: 20px;
			height: 20px;
		}
	}
</style>
