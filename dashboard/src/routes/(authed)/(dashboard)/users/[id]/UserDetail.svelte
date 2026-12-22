<script lang="ts">
	import { goto } from '$app/navigation';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import {
		api,
		csrf,
		result,
		type AccountSecurity,
		type Proof,
		type User
	} from '#lib/api/client.js';
	import { errorMessage } from '#lib/api/errors.js';
	import { meQuery, queryKeys } from '#lib/api/queries.js';
	import AccountForm from '#lib/features/auth/AccountForm.svelte';
	import NewPasswordField from '#lib/features/auth/NewPasswordField.svelte';
	import SessionList from '#lib/features/sessions/SessionList.svelte';
	import Button from '#lib/ui/Button.svelte';
	import ConfirmDialog from '#lib/ui/ConfirmDialog.svelte';
	import ErrorMessage from '#lib/ui/ErrorMessage.svelte';
	import {
		actionsClass,
		buttonClasses,
		checkboxInputClass,
		checkboxLabelClass,
		fieldHintClass,
		heading2Class,
		settingsCardClass,
		settingsStackClass
	} from '#lib/ui/styles.js';

	// The form state belongs to one user; the caller creates a new instance for another user.
	let {
		user,
		security,
		lastAdministrator = false
	}: {
		user: User;
		security: AccountSecurity;
		/** The only enabled administrator: Core refuses to demote, disable or delete it. */
		lastAdministrator?: boolean;
	} = $props();

	const queryClient = useQueryClient();
	const me = createQuery(() => meQuery());
	// svelte-ignore state_referenced_locally
	const id = user.id;
	const self = $derived(me.data?.id === id);
	let admin = $derived(user.admin);
	let disabled = $derived(user.disabled);
	let password = $state('');
	let confirming = $state(false);
	const lastAdministratorHint = 'Keep at least one enabled administrator.';

	async function saveAccess() {
		// Another administrator may have changed the other field since this page loaded.
		const changes = {
			...(admin !== user.admin && { admin }),
			...(disabled !== user.disabled && { disabled })
		};
		if (Object.keys(changes).length === 0) return;
		const saved = result(
			await api.PATCH('/web/users/{user_id}', {
				params: { path: { user_id: id }, header: csrf },
				body: changes
			})
		);
		queryClient.setQueryData(queryKeys.user(id), saved);
		void queryClient.invalidateQueries({ queryKey: queryKeys.users });
		if (self) {
			queryClient.setQueryData(queryKeys.me, saved);
			if (!saved.admin) await goto('/account');
		}
	}

	async function resetPassword(input: { proof?: Proof }) {
		result(
			await api.POST('/web/users/{user_id}/password', {
				params: { path: { user_id: id }, header: csrf },
				body: { ...input, password }
			})
		);
		password = '';
	}

	async function resetSecondFactor(input: { proof?: Proof }) {
		result(
			await api.POST('/web/users/{user_id}/mfa/reset', {
				params: { path: { user_id: id }, header: csrf },
				body: input
			})
		);
	}

	const remove = createMutation(() => ({
		mutationFn: async () => {
			result(
				await api.DELETE('/web/users/{user_id}', {
					params: { path: { user_id: id }, header: csrf }
				})
			);
		},
		onSuccess: async () => {
			if (self) {
				queryClient.clear();
				await goto('/login');
				return;
			}
			void queryClient.invalidateQueries({ queryKey: queryKeys.users });
			await goto('/');
		}
	}));
</script>

<ErrorMessage error={errorMessage(remove.error)} variant="banner" />
<div class={settingsStackClass}>
	<AccountForm id="access" title="Access" label="Save access" submit={saveAccess}>
		<label class={checkboxLabelClass}>
			<input
				type="checkbox"
				name="admin"
				class={checkboxInputClass}
				bind:checked={admin}
				disabled={lastAdministrator}
			/>
			Administrator
		</label>
		<label class={checkboxLabelClass}>
			<input
				type="checkbox"
				name="disabled"
				class={checkboxInputClass}
				bind:checked={disabled}
				disabled={lastAdministrator}
			/>
			Disabled
		</label>
		{#if lastAdministrator}
			<p class={fieldHintClass}>{lastAdministratorHint}</p>
		{/if}
	</AccountForm>
	{#if self}
		<div class={settingsCardClass}>
			<h2 class={heading2Class}>Password and second factor</h2>
			<a class={buttonClasses('secondary')} href="/account">Account</a>
		</div>
	{:else}
		<AccountForm
			id="reset-password"
			title="Reset password"
			label="Reset password"
			requiresProof
			totpEnabled={security.totp_enabled}
			success="Password reset."
			submit={resetPassword}
		>
			<NewPasswordField id="reset-password-new" bind:value={password} />
		</AccountForm>
		<AccountForm
			id="reset-mfa"
			title="Reset second factor"
			label="Reset second factor"
			requiresProof
			totpEnabled={security.totp_enabled}
			success="Second factor reset."
			submit={resetSecondFactor}
		/>
	{/if}
	<section class={settingsCardClass}>
		<h2 class={heading2Class}>Delete user</h2>
		{#if lastAdministrator}
			<p class={fieldHintClass}>{lastAdministratorHint}</p>
		{/if}
		<div class={actionsClass}>
			<Button
				variant="danger"
				busy={remove.isPending}
				busyLabel="Deleting…"
				disabled={lastAdministrator}
				onclick={() => (confirming = true)}
			>
				Delete user
			</Button>
		</div>
	</section>
	<SessionList userId={id} />
</div>

{#if confirming}
	<ConfirmDialog
		title="Delete user"
		label="Delete"
		danger
		onconfirm={() => remove.mutate()}
		onclose={() => (confirming = false)}
	>
		Delete {user.name}? Their sessions will be revoked. This cannot be undone.
	</ConfirmDialog>
{/if}
