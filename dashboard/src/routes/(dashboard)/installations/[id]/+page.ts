import { api, result } from '#lib/api.js';
import { loadDetail } from '#lib/detail.js';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ params, url }) =>
	loadDetail(url, async () =>
		result(await api.GET('/web/installations/{id}', { params: { path: { id: params.id } } }))
	);
