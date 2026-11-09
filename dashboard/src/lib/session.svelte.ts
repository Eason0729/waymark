import { api, result, type User } from './api';

export const session = $state<{ user: User | null }>({ user: null });
export async function currentUser(): Promise<User> {
	session.user = null;
	const user = result(await api.GET('/web/me'));
	session.user = user;
	return user;
}
