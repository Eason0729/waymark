<script lang="ts">
	import { placeholderRows } from '../placeholder';
	import { UserPlus } from '@lucide/svelte';
	import { api, csrf, result, type User } from '../api';
	import type { PagedList } from '../paged.svelte';
	import AccountForm from '../AccountForm.svelte';
	import Card from '../Card.svelte';
	import Dialog from '../Dialog.svelte';
	import ListRow from '../ListRow.svelte';
	import NewPasswordField from '../NewPasswordField.svelte';
	import StatusBadge from '../StatusBadge.svelte';

	let { list }: { list: PagedList<User> } = $props();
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
		await list.load();
	}
</script>

<Card placeholder={placeholderRows.users} title="Users" {list} empty="No users">
	{#snippet actions()}
		<button
			class="icon-button"
			aria-label="Enroll user"
			title="Enroll user"
			onclick={openEnrollment}><UserPlus size={16} /></button
		>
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
			<label for="user-name">Account name</label>
			<!-- svelte-ignore a11y_autofocus -->
			<input
				autofocus
				id="user-name"
				name="username"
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
			<label class="checkbox"
				><input type="checkbox" name="admin" bind:checked={admin} />Administrator</label
			>
		</AccountForm>
	</Dialog>
{/if}
