import { preloadQuery, requireUser } from '#lib/api/queryClient.js';
import { installationQuery } from '#lib/api/queries.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const user = await requireUser(url);
	const id = url.searchParams.get('id');
	if (user.admin && id) {
		await preloadQuery(url, installationQuery(id), { fresh: true });
	}
	return { user, id };
};
