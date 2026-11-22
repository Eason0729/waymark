import { test, expect, fixture, api, login, origin, output } from './support.js';
import type { BrowserContext, Page } from '@playwright/test';
async function consent(context: BrowserContext, name: string) {
	const value = fixture().oauth[name];
	await context.addCookies([
		{
			name: `__Host-waymark_oauth_${value.id}`,
			value: value.binding_token,
			domain: 'login.waymark.test',
			path: '/',
			secure: true,
			httpOnly: true,
			sameSite: 'Lax'
		}
	]);
	await context.route('https://client.example/callback?**', (route) =>
		route.fulfill({ status: 200, contentType: 'text/plain', body: 'Client callback' })
	);
	return value.id;
}
async function signIn(page: Page, name = 'member', password = fixture().user_password) {
	await page.goto('/login');
	await login(page, name, password);
	await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();
}

test('SSO consent returns a code and lists a revocable approval', async ({ page, context }) => {
	const id = await consent(context, 'approve');
	await page.goto(`/mcp?id=${id}`);
	await expect(page).toHaveURL(/\/login\?return_url=/);
	await login(page, 'member', fixture().user_password);
	await expect(page).toHaveURL(`${origin}/mcp?id=${id}`);
	await expect(page.getByText('Example approve', { exact: true })).toBeVisible();
	await expect(page.getByText('running', { exact: true })).toBeVisible();
	await expect(page.locator('strong').filter({ hasText: 'member' })).toBeVisible();
	const returnAddress = page.getByRole('button', { name: 'https://client.example/callback' });
	await expect(returnAddress).toHaveAttribute('aria-expanded', 'false');
	await returnAddress.click();
	await expect(returnAddress).toHaveAttribute('aria-expanded', 'true');
	await page.screenshot({ path: `${output}oauth-consent.png`, fullPage: true });
	await page.getByRole('button', { name: 'Approve', exact: true }).click();
	await expect(page).toHaveURL(/^https:\/\/client.example\/callback\?/);
	const callback = new URL(page.url());
	expect(callback.searchParams.get('state')).toBe('approve');
	expect(callback.searchParams.get('code')).toHaveLength(43);
	expect(callback.searchParams.get('iss')).toBe(origin);
	await page.goto('/account');
	const approval = page.getByRole('article').filter({ hasText: 'Example approve' });
	await expect(approval).toBeVisible();
	const list = await api(page, '/web/oauth/approvals');
	expect(list.data.every((item: { user: { name: string } }) => item.user.name === 'member')).toBe(
		true
	);
	expect(JSON.stringify(list.data)).not.toMatch(
		/binding_token|code_challenge|redirect_url|access_token|refresh_token/
	);
	await approval.getByRole('button', { name: 'Revoke approval' }).click();
	await expect(approval.getByText('Revoked', { exact: true })).toBeVisible();
	await page.goto(`/mcp?id=${id}`);
	await expect(page.getByText('Access was approved.')).toBeVisible();
	await expect(page.getByRole('button', { name: 'Approve', exact: true })).toHaveCount(0);
});

test('denial preserves state and creates no approval', async ({ page, context }) => {
	const id = await consent(context, 'deny');
	await signIn(page);
	await page.goto(`/mcp?id=${id}`);
	await page.getByRole('button', { name: 'Deny', exact: true }).click();
	await expect(page).toHaveURL(/^https:\/\/client.example\/callback\?/);
	const url = new URL(page.url());
	expect(url.searchParams.get('error')).toBe('access_denied');
	expect(url.searchParams.get('state')).toBe('deny');
	expect(url.searchParams.has('code')).toBe(false);
	await page.goto('/account');
	await expect(page.getByRole('heading', { name: 'MCP access', exact: true })).toBeVisible();
	expect(
		(await api(page, '/web/oauth/approvals')).data.some(
			(a: { client_name: string }) => a.client_name === 'Example deny'
		)
	).toBe(false);
});

test('lost consent response retries the same code', async ({ page, context }) => {
	const id = await consent(context, 'retry');
	await signIn(page);
	await page.goto(`/mcp?id=${id}`);
	const redirects: string[] = [];
	await page.route(`**/web/oauth/consents/${id}/decision`, async (route) => {
		const response = await route.fetch({
			url: `http://127.0.0.1:18747/web/oauth/consents/${id}/decision`,
			headers: { ...(await route.request().allHeaders()), host: 'login.waymark.test' }
		});
		expect(response.status()).toBe(200);
		redirects.push((await response.json()).redirect_url);
		if (redirects.length === 1) await route.abort('failed');
		else await route.fulfill({ response });
	});
	await page.getByRole('button', { name: 'Approve', exact: true }).click();
	await expect(page.getByRole('alert')).toContainText('Check your connection');
	await expect(page.getByRole('button', { name: 'Deny', exact: true })).toBeDisabled();
	await page.getByRole('button', { name: 'Retry approval' }).click();
	await expect(page).toHaveURL(/^https:\/\/client.example\/callback\?/);
	expect(redirects).toHaveLength(2);
	expect(redirects[0]).toBe(redirects[1]);
	await page.goto(`/mcp?id=${id}`);
	await expect(page).toHaveURL(redirects[0]);
});

test('consent requires browser binding and binds the account that makes the decision', async ({
	page,
	context
}) => {
	await signIn(page);
	await page.goto(`/mcp?id=${fixture().oauth['missing-binding'].id}`);
	await expect(page.getByRole('alert')).toContainText('expired or is unavailable');
	await expect(page.getByRole('button', { name: 'Approve', exact: true })).toHaveCount(0);
	const id = await consent(context, 'owner');
	await page.goto(`/mcp?id=${id}`);
	await expect(page.getByRole('button', { name: 'Approve', exact: true })).toBeVisible();
	await page.goto('/account');
	await page.getByRole('button', { name: 'Sign out' }).click();
	await login(page);
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	await page.goto(`/mcp?id=${id}`);
	await page.getByRole('button', { name: 'Deny', exact: true }).click();
	await expect(page).toHaveURL(/^https:\/\/client.example\/callback\?/);
	await page.goto('/account');
	await page.getByRole('button', { name: 'Sign out' }).click();
	await signIn(page);
	await page.goto(`/mcp?id=${id}`);
	await expect(page.getByRole('alert')).toContainText('different signed-in account');
});

test('mobile consent fits and unknown OAuth endpoints stay HTTP 404', async ({ page, context }) => {
	const id = await consent(context, 'mobile');
	await page.setViewportSize({ width: 320, height: 780 });
	await signIn(page);
	const response = await page.goto(`/mcp?id=${id}`);
	expect(response?.headers()['content-security-policy']).toContain("frame-ancestors 'none'");
	await expect(page.getByRole('button', { name: 'Approve', exact: true })).toBeVisible();
	expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
		true
	);
	await page.screenshot({ path: `${output}oauth-mobile.png`, fullPage: true });
	const unknown = await page.evaluate(async () => {
		const r = await fetch('/oauth/unknown');
		return { status: r.status, body: await r.text() };
	});
	expect(unknown).toEqual({ status: 404, body: '' });
});
