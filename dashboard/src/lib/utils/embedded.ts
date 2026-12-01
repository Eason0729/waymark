/**
 * In-app browsers keep their own cookie store, so a sign-in there does not reach the user's
 * browser, and some block the redirects back to a service. Returns the app's name, if any.
 */
export function embeddedBrowser(userAgent = navigator.userAgent): string | null {
	const apps: [RegExp, string][] = [
		[/\bLine\//i, 'LINE'],
		[/MessengerForiOS|MessengerLiteForiOS|Orca-Android/, 'Messenger'],
		[/Instagram/, 'Instagram'],
		[/\bFB(AN|AV|_IAB|IOS)\b/, 'Facebook'],
		[/MicroMessenger/, 'WeChat'],
		[/KAKAOTALK/i, 'KakaoTalk'],
		[/\bThreads\b|Barcelona/, 'Threads'],
		[/\bTwitter\b/, 'X'],
		// Other Android apps that open pages in a WebView.
		[/; wv\)/, 'This app']
	];
	return apps.find(([pattern]) => pattern.test(userAgent))?.[1] ?? null;
}

/** LINE opens a URL with this parameter in the system browser. */
export function lineExternalUrl(location: { href: string }): string {
	const url = new URL(location.href);
	url.searchParams.set('openExternalBrowser', '1');
	return url.href;
}
