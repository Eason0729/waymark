import { preloadQuery } from '#lib/api/queryClient.js';
import { securityQuery, sessionsQuery, userQuery, usersQuery } from '#lib/api/queries.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ params, url }) => {
	await Promise.all([
		preloadQuery(url, userQuery(params.id)),
		preloadQuery(url, securityQuery()),
		preloadQuery(url, usersQuery()),
		preloadQuery(url, sessionsQuery(params.id))
	]);
};
