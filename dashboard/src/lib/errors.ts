import { goto } from '$app/navigation';
import { ApiError, loginUrl } from './api';

/** The dashboard session ended; other 401 responses, such as `proof_failed`, are form errors. */
export function sessionExpired(error: unknown): boolean {
	return error instanceof ApiError && error.code === 'session_invalid';
}

let signingIn: Promise<void> | null = null;
/**
 * Go to sign-in, returning to `target`. Several requests can find the session expired at once,
 * such as a drawer and the page behind it; they share one navigation, and none starts once the
 * sign-in page is shown.
 */
export function goToSignIn(target: URL | Location = window.location): Promise<void> {
	if (window.location.pathname === '/login') return Promise.resolve();
	signingIn ??= goto(loginUrl(target)).finally(() => (signingIn = null));
	return signingIn;
}

/** The message for a failed request; an expired session goes to sign-in instead. */
export async function handleError(error: unknown): Promise<string> {
	if (sessionExpired(error)) {
		await goToSignIn();
		return '';
	}
	return message(error);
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
		installation_not_installed: 'Only an installed installation can be deleted.',
		installation_used_by_core: 'Core uses this installation, so it cannot be deleted.',
		installation_connected: 'Stop its Edge or Devkit before deleting the installation.',
		installation_recently_connected: 'Confirm deletion of this recently connected installation.',
		installation_has_routes: 'Delete the domains of this installation first.',
		installation_unavailable: 'Installations are unavailable. Please try again.',
		session_invalid: 'Your session has expired. Sign in again.',
		route_unknown: 'This registration no longer exists.',
		route_active: 'Stop the service before deleting its registration.',
		route_recently_online: 'Confirm deletion of this recently online service.',
		proof_required: 'Enter your current password to confirm this change.',
		proof_failed:
			'Your current password or verification code is incorrect or has already been used.',
		name_invalid: 'Enter an account name of up to 200 bytes.',
		name_unavailable: 'This account name is already in use.',
		password_policy: 'The new password does not meet the password length requirements.',
		user_unknown: 'This user no longer exists.',
		last_enabled_administrator: 'Keep at least one enabled administrator.',
		use_self_service: 'Use Account to change your own password or second factor.',
		enrollment_unknown: 'This authenticator setup no longer exists. Start again.',
		enrollment_unavailable: 'This authenticator setup is no longer available. Start again.',
		totp_already_enabled: 'An authenticator is already enabled. Refresh this page.',
		totp_not_enabled: 'Set up an authenticator before replacing recovery codes.',
		totp_digits_invalid: 'Choose either 6 or 8 authenticator digits.',
		cookie_invalid: 'Your browser sent an invalid session cookie. Clear cookies and sign in again.',
		session_unknown: 'This session no longer exists.',
		service_unavailable: 'Waymark is temporarily unavailable. Please try again.'
	};
	return messages[error.code] ?? `The request could not be completed (${error.code}).`;
}
