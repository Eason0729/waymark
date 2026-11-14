import { api, result } from './api';

const pageSize = 25;

function page(page_token?: string, page_size = pageSize) {
	return { page_size, ...(page_token ? { page_token } : {}) };
}

export const fetchInstallations = async (token?: string) =>
	result(await api.GET('/web/installations', { params: { query: page(token) } }));

export const fetchDomains = async (token?: string) =>
	result(await api.GET('/web/domains', { params: { query: page(token) } }));

/** The domains of one installation. */
export const fetchInstallationDomains = (clientId: string) => async (token?: string) =>
	result(
		await api.GET('/web/domains', {
			params: { query: { ...page(token, 10), client_id: clientId } }
		})
	);

export const fetchUsers = async (token?: string) =>
	result(await api.GET('/web/users', { params: { query: page(token) } }));

export const fetchApprovals = async (token?: string) =>
	result(await api.GET('/web/oauth/approvals', { params: { query: page(token) } }));

/** Unrevoked sessions of `userId`, or of the signed-in user. */
export const fetchSessions = (userId?: string) => async (token?: string) =>
	result(
		await api.GET('/web/sessions', {
			params: {
				query: { ...page(token, 10), revoked: false, ...(userId ? { user_id: userId } : {}) }
			}
		})
	);
