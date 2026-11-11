<script lang="ts">
	import './app.css';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api, csrf, message, result } from '#lib/api.js';
	import { session } from '#lib/session.svelte.js';
	import type { LayoutProps } from './$types';
	let { children }: LayoutProps = $props();
	let error = $state('');
	let signingOut = $state(false);
	async function logout() {
		signingOut = true;
		error = '';
		try {
			result(await api.DELETE('/web/session', { params: { header: csrf } }));
			session.user = null;
			await goto('/login');
		} catch (e) {
			error = message(e);
		} finally {
			signingOut = false;
		}
	}
</script>

<svelte:head
	><meta name="referrer" content="no-referrer" /><link
		rel="icon"
		href="/favicon.svg"
	/></svelte:head
>
<header class="topbar">
	<a class="brand" href="/" aria-label="Waymark home"
		><span class="brand-icon" aria-hidden="true">↗</span>waymark<span class="brand-label">CORE</span
		></a
	>
	{#if session.user && page.url.pathname !== '/login'}
		<nav aria-label="Main navigation">
			<a href="/" class:active={page.url.pathname === '/'}>Installations</a>
			<a href="/domains" class:active={page.url.pathname.startsWith('/domains')}>Domains</a>
			{#if session.user.admin}<a href="/users" class:active={page.url.pathname.startsWith('/users')}
					>Users</a
				>{/if}
			<a href="/access" class:active={page.url.pathname === '/access'}>MCP access</a>
			<a href="/account" class:active={page.url.pathname === '/account'}>Account security</a>
		</nav>
		<div class="account">
			<span>{session.user.name}</span><button class="quiet" onclick={logout} disabled={signingOut}
				>{signingOut ? 'Signing out…' : 'Sign out'}</button
			>
		</div>
	{:else}<span class="topbar-note">Your services. Connected.</span>{/if}
</header>
{#if error}<div class="banner error" role="alert">{error}</div>{/if}
<main id="main">
	{#key page.url.pathname + page.url.search}{@render children()}{/key}
</main>
<footer><span>Waymark</span><span>Centralized control. Distributed services.</span></footer>
