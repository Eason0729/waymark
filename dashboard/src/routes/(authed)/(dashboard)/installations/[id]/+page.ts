import { preloadQuery } from '#lib/api/queryClient.js';
import { domainsQuery, installationQuery } from '#lib/api/queries.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ params, url }) => {
	await Promise.all([
		preloadQuery(url, installationQuery(params.id)),
		preloadQuery(url, domainsQuery())
	]);
};
