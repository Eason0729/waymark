import { error, redirect } from '@sveltejs/kit';
import {
	MutationCache,
	QueryCache,
	QueryClient,
	type FetchQueryOptions,
	type QueryKey
} from '@tanstack/svelte-query';
import { ApiError, loginUrl, type User } from './client';
import { goToSignIn, message, sessionExpired } from './errors';
import { meQuery } from './queries';

export const queryClient = new QueryClient({
	queryCache: new QueryCache({
		onError: (error, query) => {
			// Redirect mounted views on session expiry; route `load()` functions handle their own redirects.
			if (query.getObserversCount() > 0 && sessionExpired(error)) void goToSignIn();
		}
	}),
	mutationCache: new MutationCache({
		onError: (error) => {
			if (sessionExpired(error)) void goToSignIn();
		}
	}),
	defaultOptions: {
		queries: {
			staleTime: 10_000,
			retry: false,
			retryOnMount: false,
			refetchOnWindowFocus: false
		}
	}
});

/** Ensure the current user is signed in before entering a route. */
export async function requireUser(url: URL): Promise<User> {
	try {
		return await queryClient.ensureQueryData({ ...meQuery(), revalidateIfStale: true });
	} catch (cause) {
		if (sessionExpired(cause)) redirect(302, loginUrl(url));
		error(cause instanceof ApiError ? cause.status : 503, message(cause));
	}
}

/**
 * Populate a query before rendering a route.
 * Expired sessions redirect to sign-in; other errors stay in the cache for inline display.
 */
export async function preloadQuery<TQueryFnData, TError, TData, TQueryKey extends QueryKey>(
	url: URL,
	options: FetchQueryOptions<TQueryFnData, TError, TData, TQueryKey>,
	{ fresh = false }: { fresh?: boolean } = {}
): Promise<void> {
	try {
		if (fresh) {
			await queryClient.fetchQuery({ ...options, staleTime: 0 });
		} else {
			await queryClient.ensureQueryData({ revalidateIfStale: true, ...options });
		}
	} catch (error) {
		if (sessionExpired(error)) redirect(302, loginUrl(url));
	}
}
