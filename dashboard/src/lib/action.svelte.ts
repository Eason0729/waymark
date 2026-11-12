import { handleError } from './errors';

/**
 * A request started from the page. It runs one at a time and keeps the subject it runs for,
 * such as the id of the row being revoked, until it settles.
 */
export class Action<T = void> {
	error = $state('');
	#running = $state<{ subject: T } | null>(null);
	#run: (subject: T) => Promise<void>;

	constructor(run: (subject: T) => Promise<void>) {
		this.#run = run;
	}

	get busy(): boolean {
		return this.#running !== null;
	}

	busyWith(subject: T): boolean {
		return this.#running !== null && this.#running.subject === subject;
	}

	run = async (subject: T): Promise<void> => {
		if (this.#running) return;
		this.#running = { subject };
		this.error = '';
		try {
			await this.#run(subject);
		} catch (e) {
			this.error = await handleError(e);
		} finally {
			this.#running = null;
		}
	};
}
