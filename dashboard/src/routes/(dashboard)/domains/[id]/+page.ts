import { api, result } from '#lib/api.js';
import { loadDetail } from '#lib/detail.js';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ params, url, depends }) => {
	depends('app:domain');
	return loadDetail(url, async () => {
		const domain = result(
			await api.GET('/web/domains/{id}', { params: { path: { id: params.id } } })
		);
		const installation = await api.GET('/web/installations/{id}', {
			params: { path: { id: domain.client_id } }
		});
		return { domain, installationName: installation.data?.name ?? domain.client_id };
	});
};
