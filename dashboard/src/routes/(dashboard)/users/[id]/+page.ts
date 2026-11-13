import { api, result } from '#lib/api.js';
import { loadDetail } from '#lib/detail.svelte.js';
import type { PageLoad } from './$types';

/** Enabled administrators; Core keeps at least one. */
async function enabledAdministrators(): Promise<number> {
	let count = 0;
	let page_token: string | undefined;
	do {
		const page = result(
			await api.GET('/web/users', {
				params: {
					query: { page_size: 200, disabled: false, ...(page_token ? { page_token } : {}) }
				}
			})
		);
		count += page.items.filter((user) => user.admin).length;
		page_token = page.next_page_token ?? undefined;
	} while (page_token);
	return count;
}

export const load = (({ params, url }) => ({
	detail: loadDetail(url, async () => {
		const [user, security, administrators] = await Promise.all([
			api.GET('/web/users/{user_id}', { params: { path: { user_id: params.id } } }).then(result),
			api.GET('/web/me/security').then(result),
			enabledAdministrators()
		]);
		const lastAdministrator = user.admin && !user.disabled && administrators <= 1;
		return { user, security, lastAdministrator };
	})
})) satisfies PageLoad;
