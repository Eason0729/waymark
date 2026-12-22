<script lang="ts">
	import { page } from '$app/state';
	import { createMutation } from '@tanstack/svelte-query';
	import { api, ApiError, csrf, result, type Challenge } from '#lib/api/client.js';
	import { errorMessage, message } from '#lib/api/errors.js';
	import { embeddedBrowser, lineExternalUrl } from '#lib/utils/embedded.js';
	import VerificationCodeField from '#lib/features/auth/VerificationCodeField.svelte';
	import Button from '#lib/ui/Button.svelte';
	import ErrorMessage from '#lib/ui/ErrorMessage.svelte';
	import Logo from '#lib/ui/Logo.svelte';
	import {
		buttonClasses,
		formLinksClass,
		inputClass,
		labelClass,
		mutedClass,
		panelClass
	} from '#lib/ui/styles.js';

	let name = $state('');
	let password = $state('');
	let code = $state('');
	/** Set when the password was accepted and a second factor is required. */
	let challenge = $state<Challenge | null>(null);
	let recovery = $state(false);
	const heading = $derived(challenge ? 'Verify your sign-in' : 'Sign in');
	const submitLabel = $derived(challenge ? 'Verify and continue' : 'Sign in');
	const allowRecovery = $derived(!!challenge?.methods.includes('recovery_code'));
	/** Sign-in is refused inside an in-app browser; the user opens this page elsewhere. */
	const embedded = embeddedBrowser();
	let copied = $state(false);

	async function copyLink() {
		try {
			await navigator.clipboard.writeText(page.url.href);
			copied = true;
		} catch {
			copied = false;
		}
	}

	async function verify(current: Challenge) {
		const factor = recovery ? { recovery_code: code.trim() } : { totp: code.trim() };
		const value = result(
			await api.POST('/web/session/challenge', {
				params: { header: csrf },
				body: { challenge_id: current.challenge_id, ...factor }
			})
		);
		window.location.assign(value.redirect_url);
	}

	async function signIn() {
		if (destination === undefined) return;
		const value = result(
			await api.POST('/web/session', {
				params: { header: csrf },
				body: { name, password, ...(destination ? { return_url: destination } : {}) }
			})
		);
		password = '';
		if ('challenge_id' in value) {
			challenge = value;
			code = '';
			recovery = false;
		} else {
			window.location.assign(value.redirect_url);
		}
	}

	const dnsLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
	const destination = $derived(
		loginDestination(page.url.hostname, page.url.searchParams.get('return_url'))
	);

	function loginDestination(hostname: string, raw: string | null): string | null | undefined {
		if (!raw) return null;
		try {
			const target = new URL(raw);
			const sameHost = target.hostname === hostname;
			const labels = hostname.split('.');
			const zone =
				labels.length > 1 &&
				!/^\d+(?:\.\d+){3}$/.test(hostname) &&
				labels.every((label) => dnsLabel.test(label))
					? labels.slice(1).join('.')
					: '';
			const siblingLabel =
				zone && target.hostname.endsWith(`.${zone}`)
					? target.hostname.slice(0, -(zone.length + 1))
					: '';
			const login =
				sameHost && decodeURIComponent(target.pathname).replace(/\/+$/, '') === '/login';
			const development = import.meta.env.DEV && target.origin === page.url.origin;
			if (
				(development || (target.protocol === 'https:' && !target.port)) &&
				!target.username &&
				!target.password &&
				(sameHost || dnsLabel.test(siblingLabel)) &&
				!login
			) {
				return target.href;
			}
		} catch {
			return undefined;
		}
		return undefined;
	}

	const submit = createMutation(() => ({
		mutationFn: () => (challenge ? verify(challenge) : signIn())
	}));

	function backToSignIn() {
		challenge = null;
		code = '';
		recovery = false;
		submit.reset();
	}
</script>

<svelte:head><title>Sign in · Waymark</title></svelte:head>
<main id="main">
	<div class="backdrop relative isolate flex min-h-svh items-center overflow-hidden">
		<section class="m-auto w-full max-w-[420px] px-4 py-6 lg:ml-[8vw]">
			<div
				class="{panelClass} border border-border p-8 shadow-[0_16px_48px_#0000001f] max-md:px-5 max-md:py-6"
			>
				<p class="m-0 mb-7 flex items-center gap-2 text-lg font-bold">
					<Logo size={32} />waymark
				</p>
				{#if embedded}
					<h2 class="m-0 mb-3 text-[22px] font-semibold">Open in your browser</h2>
					<p class={mutedClass}>
						{embedded}'s built-in browser cannot sign in to Waymark. Open this page in Safari,
						Chrome, or another browser.
					</p>
					{#if embedded === 'LINE'}
						<a
							class={buttonClasses('primary', 'md', 'mt-6 w-full')}
							href={lineExternalUrl(page.url)}
						>
							Open in browser
						</a>
					{/if}
					<Button
						variant="secondary"
						class={embedded === 'LINE' ? 'mt-2 w-full' : 'mt-6 w-full'}
						onclick={copyLink}
					>
						{copied ? 'Link copied' : 'Copy link'}
					</Button>
				{:else}
					<h2 class="m-0 mb-3 text-[22px] font-semibold">{heading}</h2>
					<form
						onsubmit={(event) => {
							event.preventDefault();
							if (!submit.isPending) submit.mutate();
						}}
					>
						{#if challenge}
							<VerificationCodeField
								id="code"
								name="code"
								{allowRecovery}
								disabled={submit.isPending}
								bind:code
								bind:recovery
								onswitch={() => submit.reset()}
							/>
						{:else}
							<label for="name" class={labelClass}>Account name</label>
							<input
								id="name"
								name="username"
								class={inputClass}
								bind:value={name}
								autocomplete="username"
								required
								disabled={submit.isPending}
							/>
							<label for="password" class={labelClass}>Password</label>
							<input
								id="password"
								name="password"
								type="password"
								class={inputClass}
								bind:value={password}
								autocomplete="current-password"
								required
								disabled={submit.isPending}
							/>
						{/if}
						<ErrorMessage
							error={destination === undefined
								? message(new ApiError(400, 'return_url_invalid'))
								: errorMessage(submit.error)}
						/>
						<Button
							variant="primary"
							type="submit"
							class="mt-6 w-full"
							busy={submit.isPending}
							busyLabel="Signing in…"
							disabled={destination === undefined}
						>
							{submitLabel}
						</Button>
					</form>
					{#if challenge}
						<div class={formLinksClass}>
							<Button variant="quiet" disabled={submit.isPending} onclick={backToSignIn}>
								Back to sign in
							</Button>
						</div>
					{/if}
				{/if}
			</div>
		</section>
	</div>
</main>

<style>
	.backdrop {
		background:
			radial-gradient(circle at 85% 50%, var(--primary-soft), transparent 60%), var(--background);
	}
	/* Honeycomb lines, fading out toward the card. */
	.backdrop::before {
		content: '';
		position: absolute;
		inset: 0;
		z-index: -1;
		background: var(--hexagon);
		mask-image:
			url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='41.57' height='72' viewBox='0 0 41.57 72'%3E%3Cpath d='M20.79 0L41.57 12V36L20.79 48L0 36V12ZM20.79 48V72' fill='none' stroke='black' stroke-width='1.5'/%3E%3C/svg%3E"),
			linear-gradient(to right, transparent 20%, black 75%);
		mask-size:
			41.57px 72px,
			100% 100%;
		mask-repeat: repeat, no-repeat;
		mask-composite: intersect;
	}
</style>
