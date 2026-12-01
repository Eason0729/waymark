import { queryOptions } from '@tanstack/svelte-query';
import { api, result } from './client';

export const queryKeys = {
	me: ['me'] as const,
	security: ['me', 'security'] as const,
	installations: ['installations'] as const,
	installation: (id: string) => ['installations', id] as const,
	domains: ['domains'] as const,
	domain: (id: string) => ['domains', id] as const,
	users: ['users'] as const,
	user: (id: string) => ['users', id] as const,
	allSessions: ['sessions'] as const,
	sessions: (userId?: string) => ['sessions', userId ?? 'me'] as const,
	approvals: ['approvals'] as const,
	oauthConsent: (id: string) => ['oauth', 'consents', id] as const
};

export function meQuery() {
	return queryOptions({
		queryKey: queryKeys.me,
		queryFn: async () => result(await api.GET('/web/me'))
	});
}

export function securityQuery() {
	return queryOptions({
		queryKey: queryKeys.security,
		queryFn: async () => result(await api.GET('/web/me/security'))
	});
}

export function installationsQuery() {
	return queryOptions({
		queryKey: queryKeys.installations,
		queryFn: async () => result(await api.GET('/web/installations'))
	});
}

export function installationQuery(id: string) {
	return queryOptions({
		queryKey: queryKeys.installation(id),
		queryFn: async () =>
			result(await api.GET('/web/installations/{id}', { params: { path: { id } } }))
	});
}

export function domainsQuery() {
	return queryOptions({
		queryKey: queryKeys.domains,
		queryFn: async () => result(await api.GET('/web/domains'))
	});
}

export function domainQuery(id: string) {
	return queryOptions({
		queryKey: queryKeys.domain(id),
		queryFn: async () => result(await api.GET('/web/domains/{id}', { params: { path: { id } } }))
	});
}

export function usersQuery() {
	return queryOptions({
		queryKey: queryKeys.users,
		queryFn: async () => result(await api.GET('/web/users'))
	});
}

export function userQuery(id: string) {
	return queryOptions({
		queryKey: queryKeys.user(id),
		queryFn: async () =>
			result(await api.GET('/web/users/{user_id}', { params: { path: { user_id: id } } }))
	});
}

export function sessionsQuery(userId?: string) {
	return queryOptions({
		queryKey: queryKeys.sessions(userId),
		queryFn: async () => {
			const query = userId ? { user_id: userId } : {};
			const sessions = result(await api.GET('/web/sessions', { params: { query } }));
			return sessions.filter((item) => !item.revoked);
		}
	});
}

export function approvalsQuery() {
	return queryOptions({
		queryKey: queryKeys.approvals,
		queryFn: async () => result(await api.GET('/web/oauth/approvals'))
	});
}

export function oauthConsentQuery(id: string) {
	return queryOptions({
		queryKey: queryKeys.oauthConsent(id),
		queryFn: async () =>
			result(await api.GET('/web/oauth/consents/{id}', { params: { path: { id } } }))
	});
}
