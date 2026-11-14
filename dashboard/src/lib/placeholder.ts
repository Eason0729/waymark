import type {
	AccountSecurity,
	DomainRegistration,
	Installation,
	OAuthApproval,
	OAuthConsentDetails,
	Session,
	User
} from './api';

/**
 * Values shown, blurred, in the real layout while the actual values load, so the page keeps
 * its shape when they arrive. Lengths resemble typical values.
 */
const uuid = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const at = '2026-01-01T00:00:00Z';

export const placeholderUser: User = {
	id: uuid(0),
	name: 'administrator',
	admin: false,
	disabled: false
};

export const placeholderSecurity: AccountSecurity = {
	totp_enabled: false,
	recovery_codes_remaining: 0
};

export const placeholderInstallation: Installation = {
	id: uuid(1),
	name: 'Development laptop',
	client_id: uuid(2),
	approved: true,
	created_at: at,
	approved_at: at,
	connected: false,
	used_by_core: false
};

export const placeholderDomain: DomainRegistration = {
	id: uuid(3),
	hostname: 'service.example.com',
	client_id: uuid(1),
	active: false
};

export const placeholderConsent: OAuthConsentDetails = {
	id: uuid(4),
	client_id: 'https://client.example.com/oauth/client.json',
	client_name: 'MCP client',
	label: 'service',
	redirect_uri: 'https://client.example.com/oauth/callback',
	scope: 'mcp',
	expires_at: at
};

function rows<T>(make: (n: number) => T): T[] {
	return [1, 2, 3].map(make);
}

export const placeholderRows = {
	installations: rows<Installation>((n) => ({ ...placeholderInstallation, id: uuid(10 + n) })),
	domains: rows<DomainRegistration>((n) => ({ ...placeholderDomain, id: uuid(20 + n) })),
	users: rows<User>((n) => ({ ...placeholderUser, id: uuid(30 + n) })),
	approvals: rows<OAuthApproval>((n) => ({
		id: uuid(40 + n),
		client_id: placeholderConsent.client_id,
		client_name: placeholderConsent.client_name,
		user: placeholderUser,
		label: placeholderConsent.label,
		scope: 'mcp',
		created_at: at,
		revoked: false
	})),
	sessions: rows<Session>((n) => ({
		id: uuid(50 + n),
		user_id: placeholderUser.id,
		created_at: at,
		expires_at: '2100-01-01T00:00:00Z',
		revoked: false
	}))
};

/** A request that never settles, for a list that only shows its placeholder rows. */
export const never = () => new Promise<never>(() => {});
