import { redirect } from '@sveltejs/kit';
import { loginUrl } from './api';
import { message, sessionExpired } from './errors';

/**
 * Load the data of a detail drawer before it opens. Errors are shown inside the drawer;
 * an expired session goes to sign-in and returns to `url`.
 */
export async function loadDetail<T>(
	url: URL,
	fetch: () => Promise<T>
): Promise<{ value: T; error: '' } | { value: null; error: string }> {
	try {
		return { value: await fetch(), error: '' };
	} catch (e) {
		if (sessionExpired(e)) redirect(307, loginUrl(url));
		return { value: null, error: message(e) };
	}
}
