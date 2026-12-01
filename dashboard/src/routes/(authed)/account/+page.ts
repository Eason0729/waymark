import { preloadQuery } from '#lib/api/queryClient.js';
import { approvalsQuery, securityQuery, sessionsQuery } from '#lib/api/queries.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ parent, url }) => {
	const { user } = await parent();
	await Promise.all([
		preloadQuery(url, securityQuery()),
		preloadQuery(url, sessionsQuery()),
		...(!user.admin ? [preloadQuery(url, approvalsQuery())] : [])
	]);
};
