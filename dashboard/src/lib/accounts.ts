import { goto } from '$app/navigation';
import { ApiError, loginUrl, message } from './api';

export async function accountError(error: unknown): Promise<string> {
	if (error instanceof ApiError && error.code === 'session_invalid') {
		await goto(loginUrl());
		return '';
	}
	return message(error);
}
