import { defineConfig } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const output = fileURLToPath(new URL('../target/dashboard/', import.meta.url));
process.env.PLAYWRIGHT_BROWSERS_PATH = `${output}browsers`;
process.env.TMPDIR = `${output}scratch`;
mkdirSync(process.env.TMPDIR, { recursive: true });

export default defineConfig({
	testDir: './tests',
	workers: 1,
	fullyParallel: false,
	timeout: 30_000,
	outputDir: `${output}test-results`,
	reporter: [['list'], ['html', { outputFolder: `${output}report`, open: 'never' }]],
	use: {
		baseURL: 'https://login.waymark.test',
		viewport: { width: 1440, height: 1000 },
		trace: 'retain-on-failure'
	},
	webServer: {
		command:
			'cargo test -p waymark-management --test dashboard --locked serve_dashboard -- --ignored --nocapture',
		cwd: '..',
		url: 'http://127.0.0.1:18747/login',
		timeout: 180_000,
		reuseExistingServer: false
	}
});
