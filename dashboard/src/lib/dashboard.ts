import { createContext } from 'svelte';
import { goto } from '$app/navigation';
import {
	api,
	result,
	type DomainRegistration,
	type Installation,
	type OAuthApproval,
	type User
} from './api';
import { Loaded } from './loaded.svelte';

export type DashboardLists = {
	installations: Loaded<Installation[]>;
	domains: Loaded<DomainRegistration[]>;
	users: Loaded<User[]>;
	approvals: Loaded<OAuthApproval[]>;
};

/** The dashboard lists, shared with the detail drawers opened over them. */
const [dashboardLists, setLists] = createContext<DashboardLists>();
export { dashboardLists };

export function createDashboardLists(): DashboardLists {
	return setLists({
		installations: new Loaded(async () => result(await api.GET('/web/installations'))),
		domains: new Loaded(async () => result(await api.GET('/web/domains'))),
		users: new Loaded(async () => result(await api.GET('/web/users'))),
		approvals: new Loaded(async () => result(await api.GET('/web/oauth/approvals')))
	});
}

/** Close a detail drawer by returning to the dashboard. */
export function closeDetail() {
	return goto('/');
}
