import createClient from 'openapi-fetch';
import type { paths, components } from '#api';

export type OAuthConsentDetails = components['schemas']['OAuthConsentDetails'];
export type OAuthApproval = components['schemas']['OAuthApproval'];
export type User = components['schemas']['User'];
export type Installation = components['schemas']['InstallationDetails'];
export type DomainRegistration = components['schemas']['DomainRegistration'];
export type Challenge = components['schemas']['LoginChallenge'];
export type AccountSecurity = components['schemas']['AccountSecurity'];
export type Proof = components['schemas']['Proof'];
export type Session = components['schemas']['Session'];
export type TotpEnrollment = components['schemas']['TotpEnrollment'];
export type RecoveryCodes = components['schemas']['RecoveryCodes'];
export const csrf = { 'X-Waymark-CSRF': '1' } as const;

export class ApiError extends Error {
	constructor(
		public status: number,
		public code: string,
		public retryAfter: string | null = null,
		public details?: unknown
	) {
		super(code);
	}
}

export const api = createClient<paths>({
	credentials: 'same-origin',
	fetch: async (request) => {
		const response = await fetch(request);
		// The shared limiter returns plain text, before the dashboard JSON handlers run.
		if (
			response.status === 429 &&
			!response.headers.get('content-type')?.includes('application/json')
		) {
			await response.body?.cancel();
			throw new ApiError(429, 'rate_limited', response.headers.get('retry-after'));
		}
		return response;
	}
});

/** An error body that is not JSON arrives as a string, despite its type. */
export function result<T>(value: {
	data?: T;
	error?: components['schemas']['ErrorResponse'];
	response: Response;
}): T {
	if (!value.response.ok) {
		throw new ApiError(
			value.response.status,
			value.error?.error?.code ?? 'request_failed',
			value.response.headers.get('retry-after'),
			value.error?.error?.details
		);
	}
	return value.data as T;
}

/** Set during sign-out: responses that arrive afterwards must not return to the previous page. */
export const signOut = { started: false };

/** The sign-in page that returns to `target`, the current location by default. */
export function loginUrl(target: URL | Location = window.location): string {
	if (signOut.started) return '/login';
	if (target.pathname === '/login') return target.pathname + target.search;
	return `/login?return_url=${encodeURIComponent(target.href)}`;
}
