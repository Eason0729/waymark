<script lang="ts">
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import { renderSVG } from 'uqr';
	import {
		api,
		csrf,
		result,
		type AccountSecurity,
		type Proof,
		type RecoveryCodes,
		type TotpEnrollment
	} from '#lib/api/client.js';
	import { errorMessage } from '#lib/api/errors.js';
	import { queryKeys } from '#lib/api/queries.js';
	import { date } from '#lib/utils/format.js';
	import AccountForm from '#lib/features/auth/AccountForm.svelte';
	import Button from '#lib/ui/Button.svelte';
	import ErrorMessage from '#lib/ui/ErrorMessage.svelte';
	import {
		buttonClasses,
		fieldHintClass,
		formLinksClass,
		inputClass,
		labelClass
	} from '#lib/ui/styles.js';
	import RecoveryCodeList from './RecoveryCodeList.svelte';

	let { security }: { security: AccountSecurity } = $props();
	const queryClient = useQueryClient();
	let enrollment = $state<TotpEnrollment | null>(null);
	let issued = $state<RecoveryCodes | null>(null);
	let code = $state('');
	let digits = $state(6);
	const recoveryCodesRemaining = $derived(`${security.recovery_codes_remaining} remaining`);

	const cancel = createMutation(() => ({
		mutationFn: async () => {
			if (!enrollment) return;
			result(
				await api.DELETE('/web/me/totp/{enrollment_id}', {
					params: { path: { enrollment_id: enrollment.id }, header: csrf }
				})
			);
		},
		onSuccess: () => {
			enrollment = null;
			code = '';
		}
	}));

	async function enroll(input: { proof?: Proof }) {
		enrollment = result(
			await api.POST('/web/me/totp/enroll', {
				params: { header: csrf },
				body: { ...input, digits }
			})
		);
	}

	async function confirm() {
		if (!enrollment) return;
		issued = result(
			await api.POST('/web/me/totp/{enrollment_id}/confirm', {
				params: { path: { enrollment_id: enrollment.id }, header: csrf },
				body: { totp: code.trim() }
			})
		);
		queryClient.setQueryData(queryKeys.security, issued.security);
		enrollment = null;
		code = '';
	}

	async function disable(input: { proof?: Proof }) {
		result(await api.POST('/web/me/totp/disable', { params: { header: csrf }, body: input }));
		queryClient.setQueryData(queryKeys.security, {
			totp_enabled: false,
			recovery_codes_remaining: 0
		});
		issued = null;
	}

	async function replaceRecoveryCodes(input: { proof?: Proof }) {
		issued = result(
			await api.POST('/web/me/recovery-codes', { params: { header: csrf }, body: input })
		);
		queryClient.setQueryData(queryKeys.security, issued.security);
	}
</script>

<div class="grid content-start gap-4">
	{#if issued}
		<RecoveryCodeList codes={issued.codes} onsaved={() => (issued = null)} />
	{/if}
	{#if security.totp_enabled}
		<AccountForm
			id="disable-totp"
			title="Authenticator"
			description="Enabled"
			label="Disable authenticator"
			requiresProof
			totpEnabled
			submit={disable}
		/>
		{#if !issued}
			<AccountForm
				id="replace-codes"
				title="Recovery codes"
				description={recoveryCodesRemaining}
				label="Replace recovery codes"
				requiresProof
				totpEnabled
				success=""
				submit={replaceRecoveryCodes}
			/>
		{/if}
	{:else if enrollment}
		<AccountForm
			id="confirm-totp"
			title="Confirm authenticator"
			label="Confirm authenticator"
			success=""
			submit={confirm}
		>
			<!-- Scanners need dark modules on a light background in either theme. -->
			<div
				class="mx-auto mt-2 mb-4 w-[200px] rounded-xl bg-white p-2 text-black [&_svg]:block [&_svg]:h-auto [&_svg]:w-full"
				role="img"
				aria-label="Authenticator QR code"
			>
				{@html renderSVG(enrollment.uri, { border: 2 })}
			</div>
			<p class="[overflow-wrap:anywhere]">
				<code data-testid="totp-secret">{enrollment.secret}</code>
			</p>
			<div class={formLinksClass}>
				<a class={buttonClasses('secondary', 'sm')} href={enrollment.uri}>Open in authenticator</a>
				<Button
					variant="quiet"
					busy={cancel.isPending}
					busyLabel="Cancelling…"
					onclick={() => cancel.mutate()}
				>
					Cancel setup
				</Button>
			</div>
			<p class={fieldHintClass}>Expires {date(enrollment.expires_at)}</p>
			<ErrorMessage error={errorMessage(cancel.error)} />
			<label for="new-totp-code" class={labelClass}>New authenticator code</label>
			<input
				id="new-totp-code"
				name="totp"
				class={inputClass}
				bind:value={code}
				autocomplete="one-time-code"
				inputmode="numeric"
				required
			/>
		</AccountForm>
	{:else}
		<AccountForm
			id="enroll-totp"
			title="Authenticator"
			label="Set up authenticator"
			requiresProof
			success=""
			submit={enroll}
		>
			<fieldset class="mt-4 border-0 p-0">
				<legend class="mb-1.5 p-0 text-[13px] font-medium">Code length</legend>
				<div class="inline-flex gap-1 rounded-[10px] border border-border p-1">
					{#each [6, 8] as option (option)}
						<label
							class="relative m-0 cursor-pointer rounded-[7px] px-3.5 py-1.5 text-[13px] font-medium text-muted-foreground has-[input:checked]:bg-primary-soft has-[input:checked]:text-primary has-[input:focus-visible]:shadow-[0_0_0_4px_var(--ring)]"
						>
							<input
								type="radio"
								name="digits"
								class="sr-only"
								value={option}
								bind:group={digits}
							/>
							{option} digits
						</label>
					{/each}
				</div>
			</fieldset>
		</AccountForm>
	{/if}
</div>
