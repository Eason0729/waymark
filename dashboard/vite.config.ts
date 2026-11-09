import { fileURLToPath } from 'node:url';
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

export default defineConfig({
	resolve: {
		alias: { '#api': fileURLToPath(new URL('../target/dashboard/api.ts', import.meta.url)) }
	},
	// Route analysis runs from target/, outside dashboard/node_modules.
	ssr: { noExternal: true },
	cacheDir: '../target/dashboard/vite',
	plugins: [
		sveltekit({
			outDir: '../target/dashboard/svelte-kit',
			adapter: adapter({
				pages: '../target/dashboard/dist',
				assets: '../target/dashboard/dist',
				fallback: 'index.html'
			}),
			compilerOptions: {
				runes: ({ filename }) => (filename.includes('node_modules') ? undefined : true)
			}
		})
	]
});
