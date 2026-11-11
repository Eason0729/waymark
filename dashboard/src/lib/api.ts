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

export function result<T>(value: {
	data?: T;
	error?: components['schemas']['ErrorResponse'];
	response: Response;
}): T {
	if (!value.response.ok) {
		throw new ApiError(
			value.response.status,
			value.error?.error.code ?? 'request_failed',
			value.response.headers.get('retry-after'),
			value.error?.error.details
		);
	}
	return value.data as T;
}

export function message(error: unknown): string {
	if (!(error instanceof ApiError))
		return 'Could not reach Waymark. Check your connection and try again.';
	if (error.code === 'password_policy' && error.details && typeof error.details === 'object') {
		const policy = error.details as Record<string, unknown>;
		if (typeof policy.minimum_length === 'number' && typeof policy.maximum_length === 'number')
			return `Use a password between ${policy.minimum_length} and ${policy.maximum_length} UTF-8 bytes.`;
	}
	if (error.code === 'authentication_limit')
		return 'Waymark has reached its account or session limit. Try again later.';
	if (error.status === 429)
		return error.retryAfter
			? `Too many requests. Try again in ${error.retryAfter} seconds.`
			: 'Too many requests. Please wait and try again.';
	const messages: Record<string, string> = {
		oauth_consent_unknown:
			'This access request has expired or is unavailable. Start again from the client.',
		oauth_consent_user_mismatch:
			'This request belongs to a different signed-in account. Start again from the client.',
		oauth_consent_unavailable:
			'This approval can no longer be completed. Start again from the client.',
		oauth_consent_decided: 'This request already has a different decision.',
		oauth_approval_unknown: 'This approval no longer exists.',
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
		route_recently_online: 'The service must stay offline for three seconds before deletion.',
		registration_unavailable: 'Registrations are unavailable. Please try again.',
		proof_required: 'Enter your current password to confirm this change.',
		proof_failed:
			'Your current password or verification code is incorrect or has already been used.',
		name_invalid: 'Enter an account name of up to 200 bytes.',
		name_unavailable: 'This account name is already in use.',
		password_policy: 'The new password does not meet the password length requirements.',
		user_unknown: 'This user no longer exists.',
		last_enabled_administrator: 'Keep at least one enabled administrator.',
		use_self_service: 'Use Account security to change your own password or second factor.',
		enrollment_unknown: 'This authenticator setup no longer exists. Start again.',
		enrollment_unavailable: 'This authenticator setup is no longer available. Start again.',
		totp_already_enabled: 'An authenticator is already enabled. Refresh this page.',
		totp_not_enabled: 'Set up an authenticator before replacing recovery codes.',
		session_unknown: 'This session no longer exists.',
		security_result_unavailable: 'This saved result is no longer current. Refresh this page.',
		request_id_reused: 'This request changed while being retried. Refresh this page.'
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
