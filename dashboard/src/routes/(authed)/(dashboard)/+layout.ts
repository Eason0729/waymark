import { redirect } from '@sveltejs/kit';
import { preloadQuery } from '#lib/api/queryClient.js';
import { approvalsQuery, domainsQuery, installationsQuery, usersQuery } from '#lib/api/queries.js';
import type { LayoutLoad } from './$types';

export const load: LayoutLoad = async ({ parent, url }) => {
	const { user } = await parent();
	if (!user.admin) redirect(302, '/account');
	await Promise.all([
		preloadQuery(url, installationsQuery()),
		preloadQuery(url, domainsQuery()),
		preloadQuery(url, usersQuery()),
		preloadQuery(url, approvalsQuery())
	]);
};
