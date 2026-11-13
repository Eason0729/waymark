import { handleError } from './errors';

export type Page<T> = { items: T[]; next_page_token?: string | null };

/** A server-paginated list that appends further pages on request. */
export class PagedList<T> {
	items = $state<T[]>([]);
	next = $state<string | null | undefined>();
	loading = $state(true);
	/** The first page has arrived or failed. */
	settled = $state(false);
	error = $state('');
	#fetch: (pageToken?: string) => Promise<Page<T>>;

	constructor(fetch: (pageToken?: string) => Promise<Page<T>>) {
		this.#fetch = fetch;
	}

	async load(more = false) {
		this.loading = true;
		this.error = '';
		try {
			const page = await this.#fetch(more ? (this.next ?? undefined) : undefined);
			this.items = more ? [...this.items, ...page.items] : page.items;
			this.next = page.next_page_token;
		} catch (e) {
			this.error = await handleError(e);
		} finally {
			this.loading = false;
			this.settled = true;
		}
	}
}
