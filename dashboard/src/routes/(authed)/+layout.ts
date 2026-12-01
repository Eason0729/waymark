import { requireUser } from '#lib/api/queryClient.js';
import type { LayoutLoad } from './$types';

export const load: LayoutLoad = async ({ url }) => {
	const user = await requireUser(url);
	return { user };
};
