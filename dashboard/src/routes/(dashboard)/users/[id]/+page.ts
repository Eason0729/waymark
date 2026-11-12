import { api, result } from '#lib/api.js';
import { loadDetail } from '#lib/detail.js';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ params, url }) =>
	loadDetail(url, async () => {
		const [user, security] = await Promise.all([
			api.GET('/web/users/{user_id}', { params: { path: { user_id: params.id } } }).then(result),
			api.GET('/web/me/security').then(result)
		]);
		return { user, security };
	});
