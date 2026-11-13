import { goToSignIn, message, sessionExpired } from './errors';

export type Detail<T> = { value: T; error: '' } | { value: null; error: string };

/**
 * Load the data of a detail drawer. The load function returns this promise unawaited, so the
 * drawer opens at once; errors are shown inside the drawer, and an expired session goes to
 * sign-in and returns to `url`.
 */
export async function loadDetail<T>(url: URL, fetch: () => Promise<T>): Promise<Detail<T>> {
	try {
		return { value: await fetch(), error: '' };
	} catch (e) {
		if (!sessionExpired(e)) return { value: null, error: message(e) };
		await goToSignIn(url);
		return { value: null, error: '' };
	}
}

/**
 * The settled detail of a streamed load. While the next one loads, such as after a refresh,
 * the previous detail stays and `loading` is set.
 */
export class StreamedDetail<T> {
	detail = $state<{ value: T | null; error: string } | null>(null);
	loading = $state(true);

	constructor(source: () => Promise<{ value: T | null; error: string }>) {
		$effect(() => {
			const pending = source();
			let current = true;
			this.loading = true;
			void pending.then((detail) => {
				if (!current) return;
				this.detail = detail;
				this.loading = false;
			});
			return () => {
				current = false;
			};
		});
	}
}
