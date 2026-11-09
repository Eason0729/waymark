import { test, expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { createHmac } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const output = fileURLToPath(new URL('../../target/dashboard/', import.meta.url));
const origin = 'https://login.waymark.test';
function fixture() {
	return JSON.parse(readFileSync(`${output}browser-fixture.json`, 'utf8')) as {
		password: string;
		user_password: string;
		totp_secret: string;
		recovery_code: string;
		revoked_id: string;
		registrations: { id: string; hostname: string; client_id: string }[];
		approval: { id: string; installation_token: string };
		denial: { id: string; installation_token: string };
		forbidden: { id: string };
	};
}

const pageErrors = new WeakMap<Page, string[]>();
test.afterEach(async ({ page }) => {
	expect(pageErrors.get(page) ?? []).toEqual([]);
});

test.beforeEach(async ({ context, page }) => {
	// Preserve the browser's production HTTPS URL, Origin and cookies while forwarding
	// transport to Core's test listener. Every API response comes from Core.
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
	pageErrors.set(page, errors);
});

async function login(page: Page, name = 'admin', password = fixture().password) {
	await page.getByLabel('Account name').fill(name);
	await page.getByLabel('Password', { exact: true }).fill(password);
	await page.getByRole('button', { name: 'Sign in', exact: true }).click();
}

async function api(page: Page, path: string, method = 'GET', body?: unknown) {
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

test('approval returns through login, names the installation, and survives reload', async ({
	page,
	context
}) => {
	const { approval } = fixture();
	await page.goto(`/approve?id=${approval.id}`);
	await expect(page).toHaveURL(new RegExp('/login\\?return_url='));
	await page.screenshot({ path: `${output}login-desktop.png`, fullPage: true });
	await login(page);
	await expect(page).toHaveURL(`${origin}/approve?id=${approval.id}`);
	await page.getByLabel('Installation name').fill('  家用 laptop  ');
	await page.screenshot({ path: `${output}approval-desktop.png`, fullPage: true });
	await page.getByRole('button', { name: 'Approve installation' }).click();
	await expect(page.getByRole('heading', { name: 'Installation approved' })).toBeVisible();
	const saved = await api(page, `/web/installations/${approval.id}`);
	expect(saved.status).toBe(200);
	expect(saved.data.name).toBe('家用 laptop');
	expect(JSON.stringify(saved.data)).not.toMatch(/installation_token|refresh_token|access_token/);
	const cookie = (await context.cookies()).find((value) => value.name === 'waymark_session');
	expect(cookie).toMatchObject({
		domain: '.waymark.test',
		secure: true,
		httpOnly: true,
		sameSite: 'Lax'
	});
	expect(await page.evaluate(() => document.cookie)).not.toContain('waymark_session');
	await page.reload();
	await expect(page.getByRole('heading', { name: 'Installation approved' })).toBeVisible();
	await page.getByRole('link', { name: 'View installations' }).click();
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	const more = page.getByRole('button', { name: 'Load more' });
	await expect(more).toBeVisible();
	await more.click();
	await expect(more).toHaveCount(0);
	await expect(page.getByRole('link', { name: '家用 laptop', exact: true })).toBeVisible();
	await page.screenshot({ path: `${output}installations-desktop.png`, fullPage: false });
	await page.getByRole('link', { name: '家用 laptop', exact: true }).click();
	await expect(page).toHaveURL(`${origin}/installations/${approval.id}`);
	await expect(page.getByRole('heading', { name: '家用 laptop' })).toBeVisible();
	await page.reload();
	await expect(page.getByRole('heading', { name: '家用 laptop' })).toBeVisible();
	await page.getByRole('button', { name: 'Sign out' }).click();
	await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();
	expect((await api(page, '/web/me')).status).toBe(401);
});

test('denial omits the name and is retained by Core', async ({ page }) => {
	await page.goto('/login');
	await login(page);
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	const { denial } = fixture();
	await page.goto(`/approve?id=${denial.id}`);
	await page.getByRole('button', { name: 'Deny', exact: true }).click();
	await expect(page.getByRole('heading', { name: 'Installation denied' })).toBeVisible();
	const saved = await api(page, `/web/installations/${denial.id}`);
	expect(saved.data.approved).toBe(false);
	expect(saved.data.name).toBeUndefined();
});

test('a member cannot approve; missing requests are reported', async ({ page }) => {
	await page.goto(`/approve?id=${fixture().forbidden.id}`);
	await login(page, 'member', fixture().user_password);
	await expect(page.getByRole('alert')).toContainText('administrator');
	await expect(page.getByRole('button', { name: 'Approve installation' })).toHaveCount(0);
	await page.goto('/');
	await expect(page.getByRole('heading', { name: 'Administrator access required' })).toBeVisible();
	await page.getByRole('button', { name: 'Sign out' }).click();
	await login(page);
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	await page.goto('/approve?id=missing');
	await expect(page.getByRole('alert')).toContainText('expired or is unavailable');
	await page.goto(`/approve?id=${fixture().revoked_id}`);
	await expect(page.getByRole('alert')).toContainText('has been revoked');
	await expect(page.getByRole('button', { name: 'Approve installation' })).toHaveCount(0);
});

test('rejects invalid passwords and external return URLs', async ({ page }) => {
	await page.goto('/login');
	await login(page, 'admin', 'wrong password');
	await expect(page.getByRole('alert')).toContainText('incorrect');
	await page.goto('/login?return_url=https%3A%2F%2Fevil.test%2F');
	await login(page);
	await expect(page.getByRole('alert')).toContainText('return address');
	await expect(page).toHaveURL(new RegExp('^https://login\\.waymark\\.test/'));
});

function totp(secret: string) {
	const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
	const bits = [...secret].map((c) => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('');
	const key = Buffer.from(bits.match(/.{8}/g)!.map((byte) => parseInt(byte, 2)));
	const counter = Buffer.alloc(8);
	counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
	const hash = createHmac('sha1', key).update(counter).digest();
	return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

test('MFA supports recovery codes and authenticator codes', async ({ page }) => {
	await page.goto('/login');
	await login(page, 'mfa-admin', fixture().user_password);
	await expect(page.getByRole('heading', { name: 'Verify your sign-in' })).toBeVisible();
	await page.getByRole('button', { name: 'Use a recovery code' }).click();
	await page.getByLabel('Recovery code', { exact: true }).fill(fixture().recovery_code);
	await page.getByRole('button', { name: 'Verify and continue' }).click();
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	await page.getByRole('button', { name: 'Sign out' }).click();
	await login(page, 'mfa-admin', fixture().user_password);
	await page.getByLabel('Verification code').fill(totp(fixture().totp_secret));
	await page.getByRole('button', { name: 'Verify and continue' }).click();
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
});

test('mobile layout and direct page fallback retain API routing', async ({ page }) => {
	await page.setViewportSize({ width: 390, height: 844 });
	await page.goto('/login');
	await page.screenshot({ path: `${output}login-mobile.png`, fullPage: true });
	await login(page);
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	await page.screenshot({ path: `${output}installations-mobile.png`, fullPage: false });
	const overflow = await page.evaluate(() =>
		[...document.querySelectorAll('body > *, header > *, main, main > *')]
			.filter((el) => el.getBoundingClientRect().right > window.innerWidth)
			.map((el) => ({
				element: el.tagName,
				class: el.className,
				width: el.getBoundingClientRect().width
			}))
	);
	expect(overflow).toEqual([]);
	const response = await page.goto('/some/random/page');
	expect(response?.status()).toBe(200);
	await expect(page.getByText('Not Found', { exact: true })).toBeVisible();
	const unknown = await page.evaluate(async () => {
		const r = await fetch('/web/unknown');
		return { status: r.status, body: await r.text() };
	});
	expect(unknown).toEqual({ status: 404, body: '' });
});

test('an approval retry reuses its request ID after the response is lost', async ({ page }) => {
	await page.goto('/login');
	await login(page);
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	const installation = await api(page, '/interconnect/install', 'POST');
	const id = installation.data.id;
	await page.goto(`/approve?id=${id}`);
	await page.getByLabel('Installation name').fill('Retry laptop');
	const requests: string[] = [];
	await page.route(`**/web/installations/${id}/decision`, async (route) => {
		requests.push(route.request().postDataJSON().request_id);
		const response = await route.fetch({
			url: `http://127.0.0.1:18747/web/installations/${id}/decision`,
			headers: { ...(await route.request().allHeaders()), host: 'login.waymark.test' }
		});
		expect(response.status()).toBe(204);
		if (requests.length === 1) await route.abort('failed');
		else await route.fulfill({ response });
	});
	await page.getByRole('button', { name: 'Approve installation' }).click();
	await expect(page.getByRole('alert')).toContainText('Check your connection');
	await page.getByRole('button', { name: 'Approve installation' }).click();
	await expect(page.getByRole('heading', { name: 'Installation approved' })).toBeVisible();
	expect(requests).toHaveLength(2);
	expect(requests[0]).toBe(requests[1]);
	await page.goto(`/approve?id=${fixture().forbidden.id}`);
	await page.getByLabel('Installation name').fill('Expired session');
	await api(page, '/web/session', 'DELETE');
	await page.getByRole('button', { name: 'Approve installation' }).click();
	await expect(page).toHaveURL(new RegExp('/login\\?return_url='));
});

test('domain registrations enforce access and support inactive deletion', async ({ page }) => {
	const [retained, running, removable] = fixture().registrations;
	await page.goto('/domains');
	await expect(page).toHaveURL(new RegExp('/login\\?return_url='));
	expect((await api(page, '/web/domains')).status).toBe(401);
	await login(page, 'member', fixture().user_password);
	await expect(page.getByRole('heading', { name: 'Administrator access required' })).toBeVisible();
	expect((await api(page, '/web/domains')).status).toBe(403);
	expect((await api(page, `/web/domains/${retained.id}`)).status).toBe(403);
	expect((await api(page, `/web/domains/${retained.id}`, 'DELETE')).status).toBe(403);
	await page.getByRole('button', { name: 'Sign out' }).click();
	await login(page);
	await page.getByRole('link', { name: 'Domains', exact: true }).click();
	await expect(page.getByRole('link', { name: retained.hostname, exact: true })).toBeVisible();
	const first = await api(page, '/web/domains?page_size=1');
	expect(first.status).toBe(200);
	expect(first.data.items).toHaveLength(1);
	expect(first.data.next_page_token).toBeTruthy();
	const second = await api(
		page,
		`/web/domains?page_size=1&page_token=${encodeURIComponent(first.data.next_page_token)}`
	);
	expect(second.data.items[0].id).not.toBe(first.data.items[0].id);
	expect((await api(page, `/web/domains/${running.id}`, 'DELETE')).status).toBe(409);
	expect((await api(page, `/web/domains/${running.id}`)).data.active).toBe(true);
	await page.goto(`/domains/${running.id}`);
	await expect(page.getByRole('button', { name: 'Delete registration' })).toBeDisabled();
	await page.goto(`/domains/${removable.id}`);
	await expect(page.getByRole('heading', { name: removable.hostname })).toBeVisible();
	await page.reload();
	await expect(page.getByRole('button', { name: 'Delete registration' })).toBeEnabled();
	page.once('dialog', (dialog) => dialog.accept());
	await page.getByRole('button', { name: 'Delete registration' }).click();
	await expect(page.getByRole('button', { name: 'Checking activity…' })).toBeDisabled();
	await expect(page).toHaveURL(`${origin}/domains`);
	expect((await api(page, `/web/domains/${removable.id}`)).status).toBe(404);
	expect((await api(page, `/web/domains/${removable.id}`, 'DELETE')).status).toBe(204);
	expect((await api(page, '/web/domains/missing')).status).toBe(404);
	await page.goto(`/domains/${retained.id}`);
	const csrf = await page.evaluate(
		async (id) => (await fetch(`/web/domains/${id}`, { method: 'DELETE' })).status,
		retained.id
	);
	expect(csrf).toBe(403);
	await page.setViewportSize({ width: 390, height: 844 });
	expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
		true
	);
	await page.screenshot({ path: `${output}domain-mobile.png`, fullPage: true });
	await page.goto('/domains');
	await expect(page.getByRole('link', { name: retained.hostname, exact: true })).toBeVisible();
	expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
		true
	);
	await page.screenshot({ path: `${output}domains-mobile.png`, fullPage: true });
});
