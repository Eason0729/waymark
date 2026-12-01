import type { DomainRegistration, Installation } from '#lib/api/client.js';

export type Tone = 'neutral' | 'positive' | 'pending';
/** The text and tone of a status badge. */
export type Status = { label: string; tone: Tone };

export function installationStatus(item: Installation): Status {
	if (item.revoked) return { label: 'Revoked', tone: 'neutral' };
	if (item.approved === false) return { label: 'Denied', tone: 'neutral' };
	if (item.client_id) return { label: 'Installed', tone: 'positive' };
	if (item.approved) return { label: 'Approved', tone: 'neutral' };
	return { label: 'Pending', tone: 'pending' };
}

export function connectionStatus(item: Installation): Status {
	if (item.connected) return { label: 'Connected', tone: 'positive' };
	return { label: 'Disconnected', tone: 'neutral' };
}

export function domainStatus(item: DomainRegistration): Status {
	if (item.active) return { label: 'Active', tone: 'positive' };
	return { label: 'Inactive', tone: 'neutral' };
}

const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

export function date(value?: string | null): string {
	if (!value) return '—';
	return dateFormat.format(new Date(value));
}
