import createClient from 'openapi-fetch';
import type { paths, components } from '#api';

export type User = components['schemas']['User'];
export type Installation = components['schemas']['InstallationDetails'];
export type DomainRegistration = components['schemas']['DomainRegistration'];
export type Challenge = components['schemas']['LoginChallenge'];
export const api = createClient<paths>({ credentials: 'same-origin' });
export const csrf = { 'X-Waymark-CSRF': '1' } as const;

export class ApiError extends Error {
	constructor(
		public status: number,
		public code: string,
		public retryAfter: string | null = null
	) {
		super(code);
	}
}

export function result<T>(value: {
	data?: T;
	error?: components['schemas']['ErrorResponse'];
	response: Response;
}): T {
	if (!value.response.ok) {
		throw new ApiError(
			value.response.status,
			value.error?.error.code ?? 'request_failed',
			value.response.headers.get('retry-after')
		);
	}
	return value.data as T;
}

export function message(error: unknown): string {
	if (!(error instanceof ApiError))
		return 'Could not reach Waymark. Check your connection and try again.';
	if (error.status === 429)
		return error.retryAfter
			? `Too many requests. Try again in ${error.retryAfter} seconds.`
			: 'Too many requests. Please wait and try again.';
	const messages: Record<string, string> = {
		authentication_failed: 'The account name, password, or verification code is incorrect.',
		challenge_unavailable: 'This sign-in attempt has expired. Sign in again.',
		factor_invalid: 'The verification code is incorrect or has already been used.',
		return_url_invalid: 'This return address is not allowed. Open Waymark directly to sign in.',
		administrator_required: 'An administrator account is required.',
		installation_unknown: 'This installation request has expired or is unavailable.',
		installation_revoked: 'This installation has been revoked.',
		installation_decided: 'This installation request already has a different decision.',
		installation_name_invalid: 'Enter a name of 1–200 characters without control characters.',
		session_invalid: 'Your session has expired. Sign in again.',
		route_unknown: 'This registration no longer exists.',
		route_active: 'Stop the service before deleting its registration.',
		route_activated: 'The service became active during the check. Its registration was kept.',
		registration_unavailable: 'Registrations are unavailable. Please try again.'
	};
	return messages[error.code] ?? `The request could not be completed (${error.code}).`;
}

export function loginUrl(): string {
	return `/login?return_url=${encodeURIComponent(window.location.href)}`;
}

export function installationState(item: Installation): string {
	if (item.revoked) return 'Revoked';
	if (item.approved === false) return 'Denied';
	if (item.client_id) return 'Installed';
	return item.approved ? 'Approved' : 'Pending';
}

export function date(value?: string | null): string {
	return value
		? new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(
				new Date(value)
			)
		: '—';
}
