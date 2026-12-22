import type { Locator, Page } from '@playwright/test';
import { test, expect, fixture, api, login, totp, output, origin } from './support.js';

const userPassword = 'An initial private password!';

async function adminLogin(page: Page) {
	await page.goto('/login');
	await login(page);
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
}

async function enroll(page: Page, name: string) {
	await adminLogin(page);
	const created = await api(page, '/web/users', 'POST', {
		name,
		password: userPassword
	});
	expect(created.status).toBe(201);
	return created.data as { id: string; name: string };
}

async function switchUser(page: Page, name: string, password = userPassword) {
	await page.getByRole('button', { name: 'Sign out' }).click();
	await login(page, name, password);
	await expect(page.getByRole('heading', { name: 'Account', exact: true })).toBeVisible();
}

async function proof(form: Locator, password: string, recoveryCode?: string) {
	await form.getByLabel('Your current password').fill(password);
	if (recoveryCode) {
		await form.getByRole('button', { name: 'Use a recovery code' }).click();
		await form.getByLabel('Your recovery code', { exact: true }).fill(recoveryCode);
	}
}

async function enableTotp(page: Page, digits = 6) {
	const setup = page.getByRole('form', { name: 'Authenticator', exact: true });
	await setup.getByText(`${digits} digits`).click();
	await proof(setup, userPassword);
	await setup.getByRole('button', { name: 'Set up authenticator' }).click();
	await expect(page.getByTestId('totp-secret')).toBeVisible();
	const secret = (await page.getByTestId('totp-secret').textContent())!;
	const confirm = page.getByRole('form', { name: 'Confirm authenticator', exact: true });
	await confirm.getByLabel('New authenticator code').fill(totp(secret, digits));
	await confirm.getByRole('button', { name: 'Confirm authenticator' }).click();
	await expect(page.getByRole('heading', { name: 'Save your recovery codes' })).toBeVisible();
	return { secret, codes: await page.locator('.recovery-codes code').allTextContents() };
}

test('authenticators can use 8-digit codes from a QR code', async ({ page }) => {
	await enroll(page, 'eight-digit-user');
	await switchUser(page, 'eight-digit-user');
	const setup = page.getByRole('form', { name: 'Authenticator', exact: true });
	await setup.getByText('8 digits').click();
	await page.screenshot({ path: `${output}totp-choice.png` });
	await proof(setup, userPassword);
	await setup.getByRole('button', { name: 'Set up authenticator' }).click();
	await expect(page.getByRole('img', { name: 'Authenticator QR code' })).toBeVisible();
	await page.screenshot({ path: `${output}totp-setup.png`, fullPage: true });
	const uri = await page.getByRole('link', { name: 'Open in authenticator' }).getAttribute('href');
	expect(new URL(uri!).searchParams.get('digits')).toBe('8');
	await page.getByRole('button', { name: 'Cancel setup', exact: true }).click();
	const { secret } = await enableTotp(page, 8);
	await page.getByRole('button', { name: 'I saved my codes' }).click();
	await page.getByRole('button', { name: 'Sign out' }).click();
	await login(page, 'eight-digit-user', userPassword);
	await page.getByLabel('Verification code').fill(totp(secret, 6, 1));
	await page.getByRole('button', { name: 'Verify and continue' }).click();
	await expect(page.getByRole('alert')).toContainText('incorrect');
	await page.getByLabel('Verification code').fill(totp(secret, 8, 1));
	await page.getByRole('button', { name: 'Verify and continue' }).click();
	await expect(page.getByRole('heading', { name: 'Account', exact: true })).toBeVisible();
});

test('administrators enroll users, manage access, and reset credentials', async ({ page }) => {
	await adminLogin(page);
	await page.getByRole('button', { name: 'Enroll user' }).click();
	const form = page.getByRole('form', { name: 'Enroll user', exact: true });
	await expect(form.getByLabel('Account name')).toBeFocused();
	await page.screenshot({ path: `${output}enroll-modal.png`, animations: 'disabled' });
	await form.getByLabel('Account name').fill('dashboard-user');
	await form.getByLabel('Initial password').fill('short');
	await expect(form.getByText('Shorter than 12 characters.')).toBeVisible();
	await form.getByLabel('Initial password').fill(userPassword);
	await form.getByRole('button', { name: 'Enroll user', exact: true }).click();
	await expect(page.getByRole('link', { name: 'dashboard-user', exact: true })).toBeVisible();
	await page.getByRole('button', { name: 'Enroll user' }).click();
	await form.getByLabel('Account name').fill('dashboard-user');
	await form.getByLabel('Initial password').fill(userPassword);
	await form.getByRole('button', { name: 'Enroll user', exact: true }).click();
	await expect(form.getByRole('alert')).toContainText('already in use');
	await page.goto('/');
	await page.getByRole('link', { name: 'dashboard-user', exact: true }).click();
	await expect(page.getByRole('heading', { name: 'dashboard-user', exact: true })).toBeVisible();
	await page.reload();
	const access = page.getByRole('form', { name: 'Access', exact: true });
	await access.getByLabel('Administrator', { exact: true }).check();
	await access.getByRole('button', { name: 'Save access' }).click();
	await expect(access.getByRole('status')).toHaveText('Change saved.');
	let user = (await api(page, '/web/users')).data.find(
		(u: { name: string }) => u.name === 'dashboard-user'
	);
	expect(user.admin).toBe(true);
	const reset = page.getByRole('form', { name: 'Reset password', exact: true });
	await reset.getByLabel('New password').fill('A replacement private password!');
	await proof(reset, 'wrong password');
	await reset.getByRole('button', { name: 'Reset password', exact: true }).click();
	await expect(reset.getByRole('alert')).toContainText('incorrect');
	await expect(page).toHaveURL(`${origin}/users/${user.id}`);
	await proof(reset, fixture().password);
	await reset.getByRole('button', { name: 'Reset password', exact: true }).click();
	await expect(reset.getByRole('status')).toHaveText('Password reset.');
	await access.getByLabel('Disabled', { exact: true }).check();
	await access.getByRole('button', { name: 'Save access' }).click();
	await expect(access.getByRole('status')).toBeVisible();
	user = (await api(page, `/web/users/${user.id}`)).data;
	expect(user.disabled).toBe(true);
	await access.getByLabel('Disabled', { exact: true }).uncheck();
	await access.getByLabel('Administrator', { exact: true }).uncheck();
	await access.getByRole('button', { name: 'Save access' }).click();
	await expect(access.getByRole('status')).toBeVisible();
	await page.setViewportSize({ width: 390, height: 844 });
	expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
	await page.screenshot({ path: `${output}user-mobile.png`, animations: 'disabled' });
	await page.goto('/');
	await expect(page.getByRole('link', { name: 'dashboard-user', exact: true })).toBeVisible();
	await page.setViewportSize({ width: 320, height: 740 });
	expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
	await page.screenshot({ path: `${output}users-mobile.png`, fullPage: true });
	await switchUser(page, 'dashboard-user', 'A replacement private password!');
	await expect(page.getByRole('link', { name: 'Dashboard', exact: true })).toHaveCount(0);
	await page.goto('/');
	await expect(page).toHaveURL(`${origin}/account`);
	expect((await api(page, `/web/users/${user.id}`, 'DELETE')).status).toBe(403);
});

test('saving access keeps a change another administrator made', async ({ page }) => {
	const user = await enroll(page, 'shared-user');
	await page.goto(`/users/${user.id}`);
	const access = page.getByRole('form', { name: 'Access', exact: true });
	await access.getByLabel('Disabled', { exact: true }).check();
	const path = `/web/users/${user.id}`;
	expect((await api(page, path, 'PATCH', { admin: true })).status).toBe(200);
	await access.getByRole('button', { name: 'Save access' }).click();
	await expect(access.getByRole('status')).toHaveText('Change saved.');
	await expect(access.getByLabel('Administrator', { exact: true })).toBeChecked();
	expect((await api(page, path)).data).toMatchObject({ admin: true, disabled: true });
});

test('a password change keeps unsaved recovery codes on the page', async ({ page }) => {
	await enroll(page, 'recovery-user');
	await switchUser(page, 'recovery-user');
	const { codes } = await enableTotp(page);
	const form = page.getByRole('form', { name: 'Password', exact: true });
	await form.getByLabel('New password', { exact: true }).fill('The new private password!');
	await proof(form, userPassword, codes[0]);
	await form.getByRole('button', { name: 'Change password' }).click();
	await expect(form.getByRole('status')).toContainText('Password changed');
	expect(await page.locator('.recovery-codes code').allTextContents()).toEqual(codes);
});

test('password changes clear the form and replace the sign-in password', async ({ page }) => {
	await enroll(page, 'password-user');
	await switchUser(page, 'password-user');
	await page.getByRole('link', { name: 'Account', exact: true }).click();
	const form = page.getByRole('form', { name: 'Password', exact: true });
	await form.getByLabel('New password', { exact: true }).fill('The new private password!');
	await proof(form, userPassword);
	await form.getByRole('button', { name: 'Change password' }).click();
	await expect(form.getByRole('status')).toContainText('Password changed');
	await expect(form.getByLabel('Your current password')).toHaveValue('');
	await expect(form.getByLabel('New password', { exact: true })).toHaveValue('');
	await page.getByRole('button', { name: 'Sign out' }).click();
	await login(page, 'password-user', userPassword);
	await expect(page.getByRole('alert')).toContainText('incorrect');
	await login(page, 'password-user', 'The new private password!');
	await expect(page.getByRole('heading', { name: 'Account', exact: true })).toBeVisible();
});

test('authenticator enrollment, cancellation, recovery replacement, and disabling', async ({
	page
}) => {
	await enroll(page, 'security-user');
	await switchUser(page, 'security-user');
	await page.goto('/account');
	let setup = page.getByRole('form', { name: 'Authenticator', exact: true });
	await proof(setup, userPassword);
	await setup.getByRole('button', { name: 'Set up authenticator' }).click();
	await expect(page.getByTestId('totp-secret')).toBeVisible();
	await page.getByRole('button', { name: 'Cancel setup', exact: true }).click();
	await expect(page.getByTestId('totp-secret')).toHaveCount(0);
	const { codes } = await enableTotp(page);
	expect(codes).toHaveLength(10);
	expect((await api(page, '/web/me/security')).data.totp_enabled).toBe(true);
	await page.screenshot({ path: `${output}account-desktop.png`, fullPage: true });
	await page.getByRole('button', { name: 'I saved my codes' }).click();
	const replace = page.getByRole('form', { name: 'Recovery codes', exact: true });
	await proof(replace, userPassword, codes[0]);
	await replace.getByRole('button', { name: 'Replace recovery codes' }).click();
	await expect(page.getByRole('heading', { name: 'Save your recovery codes' })).toBeVisible();
	const fresh = await page.locator('.recovery-codes code').allTextContents();
	expect(fresh).toHaveLength(10);
	expect(fresh).not.toEqual(codes);
	await page.reload();
	await expect(page.getByRole('heading', { name: 'Save your recovery codes' })).toHaveCount(0);
	await page.setViewportSize({ width: 390, height: 844 });
	await expect(page.getByRole('form', { name: 'Authenticator', exact: true })).toBeVisible();
	expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
	await page.screenshot({ path: `${output}account-mobile.png`, fullPage: true });
	setup = page.getByRole('form', { name: 'Authenticator', exact: true });
	await proof(setup, userPassword, codes[1]);
	await setup.getByRole('button', { name: 'Disable authenticator' }).click();
	await expect(setup.getByRole('alert')).toContainText('incorrect');
	await setup.getByLabel('Your recovery code', { exact: true }).fill(fresh[0]);
	await setup.getByRole('button', { name: 'Disable authenticator' }).click();
	await expect(page.getByRole('button', { name: 'Set up authenticator' })).toBeVisible();
	expect((await api(page, '/web/me/security')).data).toEqual({
		totp_enabled: false,
		recovery_codes_remaining: 0
	});
});

test('administrators reset MFA and disabling or deletion ends existing sessions', async ({
	page,
	context
}) => {
	const user = await enroll(page, 'reset-user');
	const adminCookies = await context.cookies();
	await context.clearCookies();
	await page.goto('/login');
	await login(page, 'reset-user', userPassword);
	await expect(page.getByRole('heading', { name: 'Account', exact: true })).toBeVisible();
	await page.goto('/account');
	await enableTotp(page);
	const userCookies = await context.cookies();
	await context.clearCookies();
	await context.addCookies(adminCookies);
	await page.goto(`/users/${user.id}`);
	const reset = page.getByRole('form', { name: 'Reset second factor', exact: true });
	await proof(reset, fixture().password);
	await reset.getByRole('button', { name: 'Reset second factor', exact: true }).click();
	await expect(reset.getByRole('status')).toHaveText('Second factor reset.');
	await context.clearCookies();
	await context.addCookies(userCookies);
	await page.goto('/account');
	await expect(page.getByRole('button', { name: 'Set up authenticator' })).toBeVisible();
	await context.clearCookies();
	await context.addCookies(adminCookies);
	await page.goto(`/users/${user.id}`);
	const access = page.getByRole('form', { name: 'Access', exact: true });
	await access.getByLabel('Disabled', { exact: true }).check();
	await access.getByRole('button', { name: 'Save access' }).click();
	await expect(access.getByRole('status')).toBeVisible();
	await context.clearCookies();
	await context.addCookies(userCookies);
	await page.goto('/account');
	await expect(page).toHaveURL(new RegExp('/login\\?return_url='));
	await context.clearCookies();
	await context.addCookies(adminCookies);
	await page.goto(`/users/${user.id}`);
	await page.getByRole('button', { name: 'Delete user', exact: true }).click();
	await page
		.getByRole('dialog', { name: 'Delete user' })
		.getByRole('button', { name: 'Delete', exact: true })
		.click();
	await expect(page).toHaveURL(`${origin}/`);
	expect((await api(page, `/web/users/${user.id}`)).status).toBe(404);
});

test('users revoke sessions and expired sessions return to sign-in', async ({ page }) => {
	await enroll(page, 'sessions-user');
	await switchUser(page, 'sessions-user');
	await page.goto('/account');
	await expect(page.getByRole('button', { name: 'Revoke session', exact: true })).toBeVisible();
	await page.getByRole('button', { name: 'Revoke session', exact: true }).click();
	await page
		.getByRole('dialog', { name: 'Revoke session' })
		.getByRole('button', { name: 'Revoke', exact: true })
		.click();
	await expect(page).toHaveURL(new RegExp('/login\\?return_url='));
	await login(page, 'sessions-user', userPassword);
	await expect(page.getByRole('heading', { name: 'Account', exact: true })).toBeVisible();
	expect(
		(await api(page, '/web/sessions')).data.filter((s: { revoked: boolean }) => s.revoked)
	).toHaveLength(1);
	const form = page.getByRole('form', { name: 'Password', exact: true });
	await form.getByLabel('New password', { exact: true }).fill('An unused private password!');
	await proof(form, userPassword);
	await api(page, '/web/session', 'DELETE');
	await form.getByRole('button', { name: 'Change password' }).click();
	await expect(page).toHaveURL(new RegExp('/login\\?return_url='));
});

test('rate-limit messages include the retry delay and preserve form fields', async ({ page }) => {
	await enroll(page, 'limited-user');
	await switchUser(page, 'limited-user');
	await page.goto('/account');
	const form = page.getByRole('form', { name: 'Password', exact: true });
	await form.getByLabel('New password', { exact: true }).fill('A new password after waiting!');
	await proof(form, userPassword);
	// Exercise the shared limiter's plain-text response without consuming the suite's quota.
	await page.route('**/web/me/password', (route) =>
		route.fulfill({ status: 429, headers: { 'retry-after': '3' }, body: 'Too many requests' })
	);
	await form.getByRole('button', { name: 'Change password' }).click();
	await expect(form.getByRole('alert')).toHaveText('Too many requests. Try again in 3 seconds.');
	await expect(form.getByLabel('Your current password')).toHaveValue(userPassword);
	await page.unroute('**/web/me/password');
	await form.getByRole('button', { name: 'Change password' }).click();
	await expect(form.getByRole('status')).toContainText('Password changed');
});

test('administrator resets require the acting administrator’s second factor', async ({ page }) => {
	const user = await enroll(page, 'mfa-proof-user');
	await page.getByRole('button', { name: 'Sign out' }).click();
	await login(page, 'mfa-admin', fixture().user_password);
	await page.getByRole('button', { name: 'Use a recovery code' }).click();
	await page.getByLabel('Recovery code', { exact: true }).fill(fixture().admin_recovery_codes[1]);
	await page.getByRole('button', { name: 'Verify and continue' }).click();
	await expect(page.getByRole('heading', { name: 'Installations', exact: true })).toBeVisible();
	await page.goto(`/users/${user.id}`);
	const form = page.getByRole('form', { name: 'Reset password', exact: true });
	await form.getByLabel('New password').fill('A password reset by an MFA administrator!');
	await proof(form, fixture().user_password, fixture().admin_recovery_codes[2]);
	await form.getByRole('button', { name: 'Reset password', exact: true }).click();
	await expect(form.getByRole('status')).toHaveText('Password reset.');
	await page.getByRole('dialog').getByRole('button', { name: 'Close' }).click();
	await expect(page).toHaveURL(`${origin}/`);
	await switchUser(page, 'mfa-proof-user', 'A password reset by an MFA administrator!');
});

test('administrators can revoke another user’s session', async ({ page, context }) => {
	const user = await enroll(page, 'revoked-user');
	const administrator = await context.cookies();
	expect(
		(await api(page, '/web/session', 'POST', { name: user.name, password: userPassword })).status
	).toBe(200);
	const member = await context.cookies();
	await context.clearCookies();
	await context.addCookies(administrator);
	await page.goto(`/users/${user.id}`);
	await expect(page.getByRole('button', { name: 'Revoke session', exact: true })).toBeVisible();
	await page.getByRole('button', { name: 'Revoke session', exact: true }).click();
	await page
		.getByRole('dialog', { name: 'Revoke session' })
		.getByRole('button', { name: 'Revoke', exact: true })
		.click();
	await expect(page.getByRole('button', { name: 'Revoke session', exact: true })).toHaveCount(0);
	await expect(page.getByRole('heading', { name: user.name, exact: true })).toBeVisible();
	await context.clearCookies();
	await context.addCookies(member);
	expect((await api(page, '/web/me')).status).toBe(401);
});

test('the only enabled administrator cannot be demoted, disabled or deleted', async ({ page }) => {
	await adminLogin(page);
	const me = (await api(page, '/web/me')).data as { id: string };
	type Account = { id: string; admin: boolean; disabled: boolean };
	const users = (await api(page, '/web/users')).data as Account[];
	const others = users.filter((user) => user.admin && !user.disabled && user.id !== me.id);
	const setDisabled = async (disabled: boolean) => {
		for (const user of others)
			expect((await api(page, `/web/users/${user.id}`, 'PATCH', { disabled })).status).toBe(200);
	};
	await setDisabled(true);
	try {
		await page.goto(`/users/${me.id}`);
		const access = page.getByRole('form', { name: 'Access', exact: true });
		await expect(access.getByLabel('Administrator')).toBeDisabled();
		await expect(access.getByLabel('Administrator')).toBeChecked();
		await expect(access.getByLabel('Disabled', { exact: true })).toBeDisabled();
		await expect(page.getByRole('button', { name: 'Delete user', exact: true })).toBeDisabled();
		await expect(page.getByText('Keep at least one enabled administrator.').first()).toBeVisible();
	} finally {
		await setDisabled(false);
	}
	await page.reload();
	const access = page.getByRole('form', { name: 'Access', exact: true });
	await expect(access.getByLabel('Administrator')).toBeEnabled();
	await expect(page.getByRole('button', { name: 'Delete user', exact: true })).toBeEnabled();
});
