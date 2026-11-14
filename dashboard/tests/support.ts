import { test as base, expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { createHmac } from 'node:crypto';
import { fileURLToPath } from 'node:url';
export { expect };
export const test = base.extend({
	page: async ({ page, context }, use) => {
		// Forward browser requests to Core while keeping the production Origin and cookies.
		await context.route(`${origin}/**`, async (route) => {
			const url = new URL(route.request().url());
			const response = await route.fetch({
				url: `http://127.0.0.1:18747${url.pathname}${url.search}`,
				headers: { ...(await route.request().allHeaders()), host: 'login.waymark.test' }
			});
			await route.fulfill({ response });
		});
		const errors: string[] = [];
		page.on('pageerror', (error) => errors.push(error.message));
		await use(page);
		// Requests still in flight when a test ends must not fail it.
		await context.unrouteAll({ behavior: 'ignoreErrors' });
		expect(errors).toEqual([]);
	}
});
export const output = fileURLToPath(new URL('../../target/dashboard/', import.meta.url));
export const origin = 'https://login.waymark.test';
export function fixture() {
	return JSON.parse(readFileSync(`${output}browser-fixture.json`, 'utf8')) as {
		oauth: Record<string, { id: string; binding_token: string }>;
		password: string;
		user_password: string;
		totp_secret: string;
		recovery_code: string;
		admin_recovery_codes: string[];
		revoked_id: string;
		registrations: { id: string; hostname: string; client_id: string }[];
		/** An Edge installation that owns one domain and has never connected. */
		edge: { id: string; hostname: string };
		approval: { id: string; installation_token: string };
		denial: { id: string; installation_token: string };
		forbidden: { id: string };
	};
}

export async function login(page: Page, name = 'admin', password = fixture().password) {
	await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();
	await page.getByLabel('Account name').fill(name);
	await page.getByLabel('Password', { exact: true }).fill(password);
	await page.getByRole('button', { name: 'Sign in', exact: true }).click();
}

export async function api(page: Page, path: string, method = 'GET', body?: unknown) {
	return page.evaluate(
		async ({ path, method, body }) => {
			const response = await fetch(path, {
				method,
				headers: { 'content-type': 'application/json', 'X-Waymark-CSRF': '1' },
				...(body === undefined ? {} : { body: JSON.stringify(body) })
			});
			const text = await response.text();
			return {
				status: response.status,
				type: response.headers.get('content-type'),
				data: text ? JSON.parse(text) : null
			};
		},
		{ path, method, body }
	);
}

/** The RFC 6238 code `offset` steps from now. */
export function totp(secret: string, digits = 6, offset = 0) {
	const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
	const bits = [...secret].map((c) => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('');
	const key = Buffer.from(bits.match(/.{8}/g)!.map((byte) => parseInt(byte, 2)));
	const counter = Buffer.alloc(8);
	counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + offset));
	const hash = createHmac('sha1', key).update(counter).digest();
	const value = (hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 10 ** digits;
	return String(value).padStart(digits, '0');
}
