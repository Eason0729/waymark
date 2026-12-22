import { embeddedBrowser } from '../src/lib/utils/embedded.js';
import { test, expect, fixture, api, login, totp, output, origin } from './support.js';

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
	const dashboard = (await context.cookies()).find((value) => value.name === 'waymark_dashboard');
	expect(dashboard).toMatchObject({
		domain: '.login.waymark.test',
		secure: true,
		httpOnly: true,
		sameSite: 'Lax'
	});
	expect(await page.evaluate(() => document.cookie)).not.toMatch(
		/waymark_session|waymark_dashboard/
	);
	await page.reload();
	await expect(page.getByRole('heading', { name: 'Installation approved' })).toBeVisible();
	await page.getByRole('main').getByRole('link', { name: 'Dashboard', exact: true }).click();
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	await expect(page.getByRole('link', { name: '家用 laptop', exact: true })).toBeVisible();
	await page.screenshot({ path: `${output}installations-desktop.png`, fullPage: false });
	await page.getByRole('link', { name: '家用 laptop', exact: true }).click();
	await expect(page).toHaveURL(`${origin}/installations/${approval.id}`);
	await expect(page.getByRole('heading', { name: '家用 laptop' })).toBeVisible();
	await page.reload();
	await expect(page.getByRole('heading', { name: '家用 laptop' })).toBeVisible();
	await page.screenshot({ path: `${output}installation-drawer.png`, animations: 'disabled' });
	await page.keyboard.press('Escape');
	await expect(page).toHaveURL(`${origin}/`);
	await expect(page.getByRole('dialog')).toHaveCount(0);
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
	await expect(page).toHaveURL(`${origin}/account`);
	await page.getByRole('button', { name: 'Sign out' }).click();
	await login(page);
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	await page.goto('/approve?id=missing');
	await expect(page.getByRole('alert')).toContainText('expired or is unavailable');
	await page.goto(`/approve?id=${fixture().revoked_id}`);
	await expect(page.getByRole('alert')).toContainText('has been revoked');
	await expect(page.getByRole('button', { name: 'Approve installation' })).toHaveCount(0);
});

test('an error page from outside Core shows its status', async ({ page }) => {
	await page.route('**/web/me', (route) =>
		route.fulfill({ status: 502, contentType: 'text/html', body: '<h1>Bad gateway</h1>' })
	);
	await page.goto('/');
	await expect(page.getByRole('heading', { name: '502' })).toBeVisible();
	await expect(page.getByText('The request could not be completed')).toBeVisible();
});

test('rejects invalid passwords and external return URLs', async ({ page }) => {
	await page.goto('/login');
	await login(page, 'admin', 'wrong password');
	await expect(page.getByRole('alert')).toContainText('incorrect');
	for (const destination of [
		'https://evil.test/',
		'https://-app.waymark.test/',
		'https://app-.waymark.test/',
		`https://${'a'.repeat(64)}.waymark.test/`,
		`${origin}/%6cogin/?return_url=loop`
	]) {
		await page.goto(`/login?return_url=${encodeURIComponent(destination)}`);
		await expect(page.getByRole('alert')).toContainText('return address');
		await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeDisabled();
	}
	await page.goto('/login?return_url=');
	await expect(page.getByRole('alert')).toHaveCount(0);
	await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeEnabled();
});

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

test('an approval retry after a lost response repeats the same decision', async ({ page }) => {
	await page.goto('/login');
	await login(page);
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	const installation = await api(page, '/interconnect/install', 'POST');
	const id = installation.data.id;
	await page.goto(`/approve?id=${id}`);
	await page.getByLabel('Installation name').fill('Retry laptop');
	const requests: unknown[] = [];
	await page.route(`**/web/installations/${id}/decision`, async (route) => {
		requests.push(route.request().postDataJSON());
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
	expect(requests[0]).toEqual(requests[1]);
	await page.goto(`/approve?id=${fixture().forbidden.id}`);
	await page.getByLabel('Installation name').fill('Expired session');
	await api(page, '/web/session', 'DELETE');
	await page.getByRole('button', { name: 'Approve installation' }).click();
	await expect(page).toHaveURL(new RegExp('/login\\?return_url='));
});

test('domain registrations enforce access and support inactive deletion', async ({ page }) => {
	const [retained, running, removable] = fixture().registrations;
	await page.goto('/');
	await expect(page).toHaveURL(new RegExp('/login\\?return_url='));
	expect((await api(page, '/web/domains')).status).toBe(401);
	await login(page, 'member', fixture().user_password);
	await expect(page).toHaveURL(`${origin}/account`);
	expect((await api(page, '/web/domains')).status).toBe(403);
	expect((await api(page, `/web/domains/${retained.id}`)).status).toBe(403);
	expect((await api(page, `/web/domains/${retained.id}`, 'DELETE')).status).toBe(403);
	await page.getByRole('button', { name: 'Sign out' }).click();
	await login(page);
	await expect(page.getByRole('link', { name: retained.hostname, exact: true })).toBeVisible();
	const listed = await api(page, '/web/domains');
	expect(listed.status).toBe(200);
	expect(listed.data.map((item: { id: string }) => item.id)).toEqual(
		expect.arrayContaining([retained.id, running.id, removable.id])
	);
	expect((await api(page, `/web/domains/${running.id}`, 'DELETE')).status).toBe(409);
	expect((await api(page, `/web/domains/${running.id}?force=true`, 'DELETE')).status).toBe(409);
	expect((await api(page, `/web/domains/${running.id}`)).data.active).toBe(true);
	await page.goto(`/domains/${running.id}`);
	await expect(page.getByRole('button', { name: 'Delete registration' })).toBeDisabled();
	await page.goto(`/domains/${removable.id}`);
	await expect(page.getByRole('heading', { name: removable.hostname })).toBeVisible();
	await page.reload();
	await expect(page.getByRole('button', { name: 'Delete registration' })).toBeEnabled();
	// Every way of leaving the confirmation except Delete keeps the registration.
	const deletions: string[] = [];
	page.on('request', (request) => {
		if (request.method() === 'DELETE') deletions.push(request.url());
	});
	const confirmation = page.getByRole('dialog', { name: 'Delete registration' });
	const leave = [
		() => confirmation.getByRole('button', { name: 'Cancel' }).click(),
		() => confirmation.getByRole('button', { name: 'Close' }).click(),
		() => page.keyboard.press('Escape'),
		() => page.mouse.click(8, 8)
	];
	const recentlyOnline = () => api(page, '/__test/recent-route', 'POST');
	for (const cancel of leave) {
		expect((await recentlyOnline()).status).toBe(200);
		await page.getByRole('button', { name: 'Delete registration' }).click();
		await expect(confirmation).toBeVisible();
		await expect(confirmation.getByRole('button', { name: 'Cancel' })).toBeFocused();
		await cancel();
		await expect(confirmation).toHaveCount(0);
		// Only the confirmation closes; the drawer stays open.
		await expect(page.getByRole('heading', { name: removable.hostname })).toBeVisible();
	}
	expect(deletions.map((url) => new URL(url).searchParams.get('force'))).toEqual(
		Array(leave.length).fill('false')
	);
	expect((await api(page, `/web/domains/${removable.id}`)).status).toBe(200);
	expect((await recentlyOnline()).status).toBe(200);
	await page.getByRole('button', { name: 'Delete registration' }).click();
	await confirmation.getByRole('button', { name: 'Delete', exact: true }).click();
	await expect(page).toHaveURL(`${origin}/`);
	expect(new URL(deletions.at(-1)!).searchParams.get('force')).toBe('true');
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
	await page.goto('/');
	await expect(page.getByRole('link', { name: retained.hostname, exact: true })).toBeVisible();
	expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
		true
	);
	await page.screenshot({ path: `${output}domains-mobile.png`, fullPage: true });
});

test('an installation is deleted once disconnected and without domains', async ({ page }) => {
	const { edge } = fixture();
	const path = `/web/installations/${edge.id}`;
	await page.goto('/');
	await login(page, 'member', fixture().user_password);
	await expect(page).toHaveURL(`${origin}/account`);
	expect((await api(page, path, 'DELETE')).status).toBe(403);
	await page.getByRole('button', { name: 'Sign out' }).click();
	await login(page);
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	const listed = async () =>
		(await api(page, '/web/installations')).data as {
			id: string;
			used_by_core: boolean;
		}[];
	// Core's own installation lists its domains and offers no deletion.
	const core = (await listed()).find((item) => item.used_by_core)!;
	await page.goto(`/installations/${core.id}`);
	const coreDrawer = page.getByRole('dialog', { name: 'Core' });
	await expect(coreDrawer.getByText('Connected', { exact: true })).toBeVisible();
	await expect(coreDrawer.getByRole('link', { name: 'running.waymark.test' })).toBeVisible();
	await expect(coreDrawer.getByText('Core uses this installation')).toBeVisible();
	await expect(coreDrawer.getByRole('button', { name: 'Delete installation' })).toHaveCount(0);
	// The Edge's domain is listed, and blocks deletion until it is deleted.
	const owned = (await api(page, '/web/domains')).data.filter(
		(item: { client_id: string }) => item.client_id === edge.id
	);
	expect(owned.map((item: { hostname: string }) => item.hostname)).toEqual([edge.hostname]);
	const refused = await api(page, path, 'DELETE');
	expect([refused.status, refused.data.error.code]).toEqual([409, 'installation_has_routes']);
	await page.goto(`/installations/${edge.id}`);
	const drawer = page.getByRole('dialog', { name: 'Build server' });
	await expect(drawer.getByText('Disconnected', { exact: true })).toBeVisible();
	await expect(drawer.getByText('Delete its domains first')).toBeVisible();
	await expect(drawer.getByRole('button', { name: 'Delete installation' })).toBeDisabled();
	await page.screenshot({ path: `${output}installation-domains.png`, animations: 'disabled' });
	await drawer.getByRole('link', { name: edge.hostname }).click();
	await expect(page.getByRole('dialog', { name: edge.hostname })).toBeVisible();
	await page.getByRole('button', { name: 'Delete registration' }).click();
	await expect(page).toHaveURL(`${origin}/`);
	await page.goto(`/installations/${edge.id}`);
	await expect(drawer.getByText('No domains')).toBeVisible();
	await expect(drawer.getByText('Delete its domains first')).toHaveCount(0);
	const remove = drawer.getByRole('button', { name: 'Delete installation' });
	await expect(remove).toBeEnabled();
	expect((await api(page, '/__test/recent-installation', 'POST')).status).toBe(200);
	await remove.click();
	const confirmation = page.getByRole('dialog', { name: 'Delete installation' });
	await expect(confirmation).toContainText('Cloudflare tunnel');
	await confirmation.getByRole('button', { name: 'Delete', exact: true }).click();
	await expect(page).toHaveURL(`${origin}/`);
	expect((await listed()).some((item) => item.id === edge.id)).toBe(false);
	expect((await api(page, path)).status).toBe(404);
	expect((await api(page, path, 'DELETE')).status).toBe(204);
});

test('detail drawers open over the same dashboard without reloading it', async ({ page }) => {
	await page.goto('/');
	await login(page);
	const users = page.getByRole('region', { name: 'Users', exact: true });
	await expect(users.getByRole('link', { name: 'admin', exact: true })).toBeVisible();
	// Record removals of the dashboard and header, and every list request, from now on.
	await page.evaluate(() => {
		const marks = window as unknown as { removed: string[] };
		marks.removed = [];
		const watched = [document.querySelector('.card-grid'), document.querySelector('.topbar nav')];
		new MutationObserver(() => {
			for (const node of watched) if (!node?.isConnected) marks.removed.push(node?.className ?? '');
		}).observe(document.body, { childList: true, subtree: true });
	});
	const lists: string[] = [];
	page.on('request', (request) => {
		const url = new URL(request.url());
		if (/^\/web\/(installations|domains|users|oauth\/approvals)$/.test(url.pathname))
			lists.push(url.pathname);
	});
	await users.getByRole('link', { name: 'admin', exact: true }).click();
	await expect(page.getByRole('dialog', { name: 'admin' })).toBeVisible();
	await page.keyboard.press('Escape');
	await expect(page.getByRole('dialog')).toHaveCount(0);
	await page
		.getByRole('region', { name: 'Domains', exact: true })
		.getByRole('link')
		.first()
		.click();
	await expect(page.getByRole('dialog')).toBeVisible();
	await page.getByRole('dialog').getByRole('button', { name: 'Close' }).click();
	await expect(page.getByRole('dialog')).toHaveCount(0);
	expect(await page.evaluate(() => (window as unknown as { removed: string[] }).removed)).toEqual(
		[]
	);
	// Cached lists are shared with the drawers; neither drawer reloads a list.
	expect(lists).toEqual([]);
});

test('tab switches fetch data before switching and reuse cached dashboard lists', async ({
	page
}) => {
	await page.goto('/');
	await login(page);
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	// Hold /web/me/security to confirm the Account tab waits for its data before rendering.
	let releaseSecurity!: () => void;
	const securityHeld = new Promise<void>((resolve) => {
		releaseSecurity = resolve;
	});
	let securityRequested!: () => void;
	const onSecurityRequested = new Promise<void>((resolve) => {
		securityRequested = resolve;
	});
	await page.route('**/web/me/security', async (route) => {
		securityRequested();
		await securityHeld;
		await route.fallback();
	});
	await page.getByRole('link', { name: 'Account', exact: true }).click();
	await onSecurityRequested;
	// Still on Dashboard while Account data is in flight.
	await expect(page).toHaveURL(`${origin}/`);
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	releaseSecurity();
	await expect(page).toHaveURL(`${origin}/account`);
	await expect(page.getByRole('form', { name: 'Password', exact: true })).toBeVisible();
	await expect(page.getByText('Loading…')).toHaveCount(0);
	await page.unroute('**/web/me/security');

	// Switching back to Dashboard reuses the fresh cached lists without re-fetching.
	const lists: string[] = [];
	page.on('request', (request) => {
		const url = new URL(request.url());
		if (/^\/web\/(installations|domains|users|oauth\/approvals)$/.test(url.pathname))
			lists.push(url.pathname);
	});
	await page.getByRole('link', { name: 'Dashboard', exact: true }).click();
	await expect(page).toHaveURL(`${origin}/`);
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	expect(lists).toEqual([]);
});

test('detail values copy their text and stay on one line', async ({ page, context }) => {
	await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin });
	await page.setViewportSize({ width: 390, height: 844 });
	const [domain] = fixture().registrations;
	await page.goto(`/domains/${domain.id}`);
	await login(page);
	const drawer = page.getByRole('dialog', { name: domain.hostname });
	await drawer.getByRole('button', { name: domain.hostname, exact: true }).click();
	expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
		`https://${domain.hostname}`
	);
	await expect(drawer.getByRole('status').filter({ hasText: 'Copied' })).toHaveCount(1);
	const id = drawer.getByRole('button', { name: domain.id, exact: true });
	await id.click();
	expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(domain.id);
	const value = id.locator('.value');
	const lines = await value.evaluate((element) => element.getClientRects().length);
	expect(lines).toBe(1);
	expect(
		await drawer.evaluate((element) => {
			const body = element.querySelector('.dialog-body')!;
			return body.scrollWidth <= body.clientWidth;
		})
	).toBe(true);
	await page.screenshot({ path: `${output}domain-copy-mobile.png` });
});

test('in-app browsers are asked to open the sign-in page in a browser', async ({ page }) => {
	await page.addInitScript(() =>
		Object.defineProperty(navigator, 'userAgent', {
			get: () =>
				'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Safari Line/14.17.0'
		})
	);
	await page.goto('/login?return_url=https%3A%2F%2Fapp.waymark.test%2F');
	await expect(page.getByRole('heading', { name: 'Open in your browser' })).toBeVisible();
	await expect(page.getByLabel('Account name')).toHaveCount(0);
	const open = page.getByRole('link', { name: 'Open in browser' });
	const href = new URL((await open.getAttribute('href'))!);
	expect(href.searchParams.get('openExternalBrowser')).toBe('1');
	expect(href.searchParams.get('return_url')).toBe('https://app.waymark.test/');
	await expect(page.getByRole('button', { name: 'Copy link' })).toBeVisible();
});

test('in-app browsers are told apart from ordinary browsers', () => {
	const inApp = {
		LINE: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Safari Line/14.17.0',
		Messenger:
			'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [FBAN/MessengerForiOS;FBAV/480.0.0.42.109;FBBV/1;FBDV/iPhone15,2;FBMD/iPhone;FBSN/iOS;FBSV/18.0;FBSS/3;FBCR/;FBID/phone;FBLC/zh_TW;FBOP/5]',
		// Android
		'Messenger ':
			'Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A.240805.005; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/128.0.6613.127 Mobile Safari/537.36 [FB_IAB/Orca-Android;FBAV/475.0.0.41.109;]',
		Facebook:
			'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [FBAN/FBIOS;FBAV/482.0.0.37.106;FBBV/1;FBDV/iPhone15,2;FBMD/iPhone;FBSN/iOS;FBSV/18.0]',
		Instagram:
			'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Instagram 350.0.0.0.0 (iPhone15,2; iOS 18_0; zh_TW; zh-Hant; scale=3.00; 1179x2556)'
	};
	for (const [app, userAgent] of Object.entries(inApp))
		expect(embeddedBrowser(userAgent), app).toBe(app.trim());
	for (const userAgent of [
		'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1',
		'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/130.0.6723.90 Mobile/15E148 Safari/604.1',
		'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36',
		'Mozilla/5.0 (Android 14; Mobile; rv:132.0) Gecko/132.0 Firefox/132.0',
		'Mozilla/5.0 (Linux; Android 14; SAMSUNG SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36',
		'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15',
		'Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0'
	])
		expect(embeddedBrowser(userAgent), userAgent).toBeNull();
});
