import { preloadQuery } from '#lib/api/queryClient.js';
import { domainQuery, installationsQuery } from '#lib/api/queries.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ params, url }) => {
	await Promise.all([
		preloadQuery(url, domainQuery(params.id)),
		preloadQuery(url, installationsQuery())
	]);
};
