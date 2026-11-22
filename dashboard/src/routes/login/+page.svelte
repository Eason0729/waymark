<script lang="ts">
	import { page } from '$app/state';
	import { api, ApiError, csrf, result, type Challenge } from '#lib/api.js';
	import { message } from '#lib/errors.js';
	import { Action } from '#lib/action.svelte.js';
	import BusyButton from '#lib/BusyButton.svelte';
	import ErrorMessage from '#lib/ErrorMessage.svelte';
	import Logo from '#lib/Logo.svelte';
	import VerificationCodeField from '#lib/VerificationCodeField.svelte';
	import { embeddedBrowser, lineExternalUrl } from '#lib/embedded.js';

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

	async function verify(challenge: Challenge) {
		const factor = recovery ? { recovery_code: code.trim() } : { totp: code.trim() };
		const value = result(
			await api.POST('/web/session/challenge', {
				params: { header: csrf },
				body: { challenge_id: challenge.challenge_id, ...factor }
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
		} else window.location.assign(value.redirect_url);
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
			if (
				target.protocol === 'https:' &&
				!target.port &&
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
	const submit = new Action(() => (challenge ? verify(challenge) : signIn()));
	function backToSignIn() {
		challenge = null;
		code = '';
		recovery = false;
		submit.error = '';
	}
</script>

<svelte:head><title>Sign in · Waymark</title></svelte:head>
<div class="backdrop">
	<section class="shell">
		<div class="panel card">
			<p class="brand"><Logo size={32} />waymark</p>
			{#if embedded}
				<h2>Open in your browser</h2>
				<p class="muted">
					{embedded}'s built-in browser cannot sign in to Waymark. Open this page in Safari, Chrome,
					or another browser.
				</p>
				{#if embedded === 'LINE'}<a class="button primary" href={lineExternalUrl(page.url)}
						>Open in browser</a
					>{/if}
				<button class="secondary" onclick={copyLink}>{copied ? 'Link copied' : 'Copy link'}</button>
			{:else}
				<h2>{heading}</h2>
				<form
					onsubmit={(event) => {
						event.preventDefault();
						void submit.run();
					}}
				>
					{#if challenge}
						<VerificationCodeField
							id="code"
							name="code"
							{allowRecovery}
							disabled={submit.busy}
							bind:code
							bind:recovery
							onswitch={() => (submit.error = '')}
						/>
					{:else}
						<label for="name">Account name</label><input
							id="name"
							name="username"
							bind:value={name}
							autocomplete="username"
							required
							disabled={submit.busy}
						/>
						<label for="password">Password</label><input
							id="password"
							name="password"
							type="password"
							bind:value={password}
							autocomplete="current-password"
							required
							disabled={submit.busy}
						/>
					{/if}
					<ErrorMessage
						error={destination === undefined
							? message(new ApiError(400, 'return_url_invalid'))
							: submit.error}
					/>
					<BusyButton
						class="primary"
						type="submit"
						busy={submit.busy}
						disabled={destination === undefined}
						label={submitLabel}
						busyLabel="Signing in…"
					/>
				</form>
				{#if challenge}<div class="form-links">
						<button class="quiet" disabled={submit.busy} onclick={backToSignIn}
							>Back to sign in</button
						>
					</div>{/if}
			{/if}
		</div>
	</section>
</div>

<style>
	.backdrop {
		position: relative;
		isolation: isolate;
		min-height: 100svh;
		display: flex;
		align-items: center;
		overflow: hidden;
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
	.shell {
		width: 100%;
		max-width: 420px;
		margin: auto;
		padding: 24px 16px;
	}
	.card {
		padding: 32px;
		border: 1px solid var(--border);
		box-shadow: 0 16px 48px #0000001f;
	}
	.brand {
		margin: 0 0 28px;
	}
	h2 {
		font-size: 22px;
	}
	.card :global(.primary),
	.card > .secondary {
		width: 100%;
		margin-top: 24px;
	}
	.card > .button + .secondary {
		margin-top: 8px;
	}
	@media (min-width: 1024px) {
		.shell {
			margin: auto auto auto 8vw;
		}
	}
	@media (max-width: 760px) {
		.card {
			padding: 24px 20px;
		}
	}
</style>
