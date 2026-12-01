<script lang="ts">
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { UserPlus } from '@lucide/svelte';
	import { api, csrf, result } from '#lib/api/client.js';
	import { errorMessage } from '#lib/api/errors.js';
	import { queryKeys, usersQuery } from '#lib/api/queries.js';
	import AccountForm from '#lib/features/auth/AccountForm.svelte';
	import NewPasswordField from '#lib/features/auth/NewPasswordField.svelte';
	import Button from '#lib/ui/Button.svelte';
	import Card from '#lib/ui/Card.svelte';
	import Dialog from '#lib/ui/Dialog.svelte';
	import ListRow from '#lib/ui/ListRow.svelte';
	import StatusBadge from '#lib/ui/StatusBadge.svelte';
	import {
		checkboxInputClass,
		checkboxLabelClass,
		inputClass,
		labelClass
	} from '#lib/ui/styles.js';

	const queryClient = useQueryClient();
	const users = createQuery(() => usersQuery());
	let enrolling = $state(false);
	let name = $state('');
	let password = $state('');
	let admin = $state(false);

	function openEnrollment() {
		name = '';
		password = '';
		admin = false;
		enrolling = true;
	}

	async function enroll() {
		result(
			await api.POST('/web/users', { params: { header: csrf }, body: { name, password, admin } })
		);
		enrolling = false;
		await queryClient.invalidateQueries({ queryKey: queryKeys.users });
	}
</script>

<Card
	title="Users"
	items={users.data}
	fetching={users.isFetching}
	onrefresh={() => void users.refetch()}
	error={errorMessage(users.error)}
	empty="No users"
>
	{#snippet actions()}
		<Button variant="icon" aria-label="Enroll user" title="Enroll user" onclick={openEnrollment}>
			<UserPlus size={16} />
		</Button>
	{/snippet}
	{#snippet row(user)}
		<ListRow href={`/users/${encodeURIComponent(user.id)}`} title={user.name}>
			{#snippet trailing()}
				{#if user.admin}<StatusBadge label="Admin" tone="pending" />{/if}
				{#if user.disabled}<StatusBadge label="Disabled" />{/if}
			{/snippet}
		</ListRow>
	{/snippet}
</Card>

{#if enrolling}
	<Dialog title="Enroll user" placement="center" onclose={() => (enrolling = false)}>
		<AccountForm
			id="enroll-user"
			title="Enroll user"
			label="Enroll user"
			success=""
			embedded
			submit={enroll}
		>
			<label for="user-name" class={labelClass}>Account name</label>
			<!-- svelte-ignore a11y_autofocus -->
			<input
				autofocus
				id="user-name"
				name="username"
				class={inputClass}
				bind:value={name}
				autocomplete="off"
				required
			/>
			<NewPasswordField
				id="user-password"
				label="Initial password"
				name="password"
				bind:value={password}
			/>
			<label class={checkboxLabelClass}>
				<input type="checkbox" name="admin" class={checkboxInputClass} bind:checked={admin} />
				Administrator
			</label>
		</AccountForm>
	</Dialog>
{/if}
