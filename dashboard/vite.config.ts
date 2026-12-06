import { request } from 'node:http';
import { fileURLToPath } from 'node:url';
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig, type Plugin } from 'vite';

/** Keep in sync with xtask/src/dashboard_dev.rs. */
const backend = { host: '127.0.0.1', port: 18748 };
const managementOrigin = 'https://login.waymark.test';

/**
 * Forward /web to the development backend as if the browser were on the management hostname:
 * Host, Origin and absolute URLs are rewritten, and cookies lose their Domain attribute.
 */
function developmentBackend(): Plugin {
	return {
		name: 'waymark-development-backend',
		apply: 'serve',
		configureServer(server) {
			server.middlewares.use((req, res, next) => {
				if (!req.url?.startsWith('/web/')) return next();
				const devOrigin = `http://${req.headers.host}`;
				const chunks: Buffer[] = [];
				req.on('data', (chunk: Buffer) => chunks.push(chunk));
				req.on('end', () => {
					const body = Buffer.from(
						Buffer.concat(chunks).toString().replaceAll(devOrigin, managementOrigin)
					);
					const headers = { ...req.headers, host: new URL(managementOrigin).host };
					// Other origins pass through unchanged, so Core still rejects them.
					if (headers.origin === devOrigin) headers.origin = managementOrigin;
					delete headers.referer;
					// Bodies are rewritten as text.
					delete headers['accept-encoding'];
					headers['content-length'] = String(body.length);
					const upstream = request(
						{ ...backend, method: req.method, path: req.url, headers },
						(response) => {
							const parts: Buffer[] = [];
							response.on('data', (chunk: Buffer) => parts.push(chunk));
							response.on('end', () => {
								const text = Buffer.concat(parts)
									.toString()
									.replaceAll(managementOrigin, devOrigin);
								const cookies = response.headers['set-cookie']?.map((cookie) =>
									cookie.replace(/;\s*Domain=[^;]*/i, '')
								);
								res.writeHead(response.statusCode ?? 502, {
									...response.headers,
									...(cookies ? { 'set-cookie': cookies } : {}),
									'content-length': Buffer.byteLength(text)
								});
								res.end(text);
							});
						}
					);
					upstream.on('error', () => {
						res.writeHead(502, { 'content-type': 'text/plain' });
						res.end('Development backend unavailable. Run `just dashboard-dev`.');
					});
					upstream.end(body);
				});
			});
		}
	};
}

export default defineConfig({
	resolve: {
		alias: { '#api': fileURLToPath(new URL('../target/dashboard/api.ts', import.meta.url)) }
	},
	// Route analysis runs from target/, outside dashboard/node_modules.
	ssr: { noExternal: true },
	cacheDir: '../target/dashboard/vite',
	plugins: [
		developmentBackend(),
		tailwindcss(),
		sveltekit({
			outDir: '../target/dashboard/svelte-kit',
			adapter: adapter({
				pages: '../target/dashboard/dist',
				assets: '../target/dashboard/dist',
				fallback: 'index.html',
				precompress: true
			}),
			compilerOptions: {
				runes: ({ filename }) => (filename.includes('node_modules') ? undefined : true)
			}
		})
	]
});
