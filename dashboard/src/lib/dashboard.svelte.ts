import { goto } from '$app/navigation';
import {
	api,
	result,
	type DomainRegistration,
	type Installation,
	type OAuthApproval,
	type User
} from './api';
import { fetchApprovals, fetchDomains, fetchInstallations, fetchUsers } from './lists';
import { PagedList } from './paged.svelte';

function createLists() {
	const installationNames = $state<Record<string, string>>({});
	async function nameInstallations(ids: string[]) {
		const unknown = new Set(ids.filter((id) => !installationNames[id]));
		await Promise.allSettled(
			[...unknown].map(async (id) => {
				const installation = result(
					await api.GET('/web/installations/{id}', { params: { path: { id } } })
				);
				if (installation.name) installationNames[id] = installation.name;
			})
		);
	}
	return {
		installationNames,
		installations: new PagedList<Installation>(fetchInstallations),
		domains: new PagedList<DomainRegistration>(async (token) => {
			const domains = await fetchDomains(token);
			await nameInstallations(domains.items.map((item) => item.client_id));
			return domains;
		}),
		users: new PagedList<User>(fetchUsers),
		approvals: new PagedList<OAuthApproval>(fetchApprovals)
	};
}

/**
 * The dashboard lists outlive navigation, so returning to the dashboard shows the previous
 * items while they refresh. They belong to one signed-in user.
 */
let owner: string | null = null;
let lists = createLists();
export function dashboardLists(userId: string) {
	if (owner !== userId) {
		owner = userId;
		lists = createLists();
	}
	return lists;
}

/** Close a detail drawer by returning to the dashboard. */
export function closeDetail() {
	return goto('/');
}
