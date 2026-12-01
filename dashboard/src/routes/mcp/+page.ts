import { preloadQuery, requireUser } from '#lib/api/queryClient.js';
import { oauthConsentQuery } from '#lib/api/queries.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const user = await requireUser(url);
	const id = url.searchParams.get('id');
	if (id) {
		await preloadQuery(url, oauthConsentQuery(id), { fresh: true });
	}
	return { user, id };
};
