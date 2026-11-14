import { api, result } from '#lib/api.js';
import { loadDetail } from '#lib/detail.svelte.js';
import type { PageLoad } from './$types';

export const load = (({ params, url, depends }) => {
	depends('app:installation');
	return {
		detail: loadDetail(url, async () =>
			result(await api.GET('/web/installations/{id}', { params: { path: { id: params.id } } }))
		)
	};
}) satisfies PageLoad;
