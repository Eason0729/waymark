import { api, result, type User } from './api';

export const session = $state<{ user: User | null }>({ user: null });
/** Refresh the signed-in user; the previous value stays visible until the answer arrives. */
export async function currentUser(): Promise<User> {
	try {
		session.user = result(await api.GET('/web/me'));
		return session.user;
	} catch (e) {
		session.user = null;
		throw e;
	}
}
