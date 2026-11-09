<script lang="ts">
	import { page } from '$app/state';
	import { api, csrf, message, result, type Challenge } from '#lib/api.js';
	let name = $state('');
	let password = $state('');
	let code = $state('');
	let challenge = $state<Challenge | null>(null);
	let recovery = $state(false);
	let busy = $state(false);
	let error = $state('');
	async function submit(event: SubmitEvent) {
		event.preventDefault();
		busy = true;
		error = '';
		try {
			if (challenge) {
				const value = result(
					await api.POST('/web/session/challenge', {
						params: { header: csrf },
						body: {
							challenge_id: challenge.challenge_id,
							...(recovery ? { recovery_code: code.trim() } : { totp: code.trim() })
						}
					})
				);
				window.location.assign(value.redirect_url);
			} else {
				const returnUrl = page.url.searchParams.get('return_url');
				const value = result(
					await api.POST('/web/session', {
						params: { header: csrf },
						body: { name, password, ...(returnUrl ? { return_url: returnUrl } : {}) }
					})
				);
				password = '';
				if ('challenge_id' in value) {
					challenge = value;
					code = '';
				} else window.location.assign(value.redirect_url);
			}
		} catch (e) {
			error = message(e);
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head><title>Sign in · Waymark</title></svelte:head>
<section class="auth-shell">
	<div class="auth-intro">
		<p class="eyebrow">WAYMARK SSO</p>
		<h1>One place.<br />All your services.</h1>
		<p class="muted">Sign in to your Waymark account to continue.</p>
		<div class="connection-art" aria-hidden="true">
			<span class="node">↗</span><span class="line"></span><span class="node small">↗</span><span
				class="line"
			></span><span class="node small">↗</span>
		</div>
	</div>
	<div class="panel auth-card">
		<p class="eyebrow">{challenge ? 'SECOND FACTOR' : 'WELCOME BACK'}</p>
		<h2>{challenge ? 'Verify your sign-in' : 'Sign in'}</h2>
		<p class="muted">
			{challenge
				? recovery
					? 'Enter one of your unused recovery codes.'
					: 'Enter the code from your authenticator app.'
				: 'Use the account provided by your administrator.'}
		</p>
		<form onsubmit={submit}>
			{#if challenge}
				<label for="code">{recovery ? 'Recovery code' : 'Verification code'}</label><input
					id="code"
					name="code"
					bind:value={code}
					autocomplete="one-time-code"
					inputmode={recovery ? 'text' : 'numeric'}
					required
					disabled={busy}
				/>
			{:else}
				<label for="name">Account name</label><input
					id="name"
					name="username"
					bind:value={name}
					autocomplete="username"
					required
					disabled={busy}
				/>
				<label for="password">Password</label><input
					id="password"
					name="password"
					type="password"
					bind:value={password}
					autocomplete="current-password"
					required
					disabled={busy}
				/>
			{/if}
			{#if error}<p class="form-error" role="alert">{error}</p>{/if}
			<button class="primary full" type="submit" disabled={busy}
				>{busy ? 'Signing in…' : challenge ? 'Verify and continue' : 'Sign in'}<span
					aria-hidden="true">↗</span
				></button
			>
		</form>
		{#if challenge}<div class="form-links">
				{#if challenge.methods.includes('recovery_code')}<button
						class="quiet"
						disabled={busy}
						onclick={() => {
							recovery = !recovery;
							code = '';
							error = '';
						}}>{recovery ? 'Use authenticator app' : 'Use a recovery code'}</button
					>{/if}<button
					class="quiet"
					disabled={busy}
					onclick={() => {
						challenge = null;
						code = '';
						error = '';
					}}>Back to sign in</button
				>
			</div>{/if}
	</div>
</section>
