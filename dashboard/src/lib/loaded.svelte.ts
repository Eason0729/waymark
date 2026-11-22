import { handleError } from './errors';

/**
 * A value the page fetches, such as a list or the subject of a drawer. `load` fetches it again,
 * such as after an action, and the previous value stays shown meanwhile. Only the latest request
 * settles it.
 */
export class Loaded<T> {
	value = $state<T | null>(null);
	error = $state('');
	loading = $state(false);
	#fetch: () => Promise<T>;
	#latest = 0;

	constructor(fetch: () => Promise<T>) {
		this.#fetch = fetch;
	}

	load = async (): Promise<void> => {
		const request = ++this.#latest;
		this.loading = true;
		this.error = '';
		try {
			const value = await this.#fetch();
			if (request === this.#latest) this.value = value;
		} catch (e) {
			const error = await handleError(e);
			if (request === this.#latest) this.error = error;
		}
		if (request === this.#latest) this.loading = false;
	};
}
