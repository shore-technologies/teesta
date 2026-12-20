// @ts-check
import { base } from '../data/build.mjs';

/**
 * Adds /versions.json to the dev server and to a build for the root of a
 * site: the list of versions that the selector in the header reads, with the
 * one version of the build in it. A site of several versions has its own
 * list, which scripts/site.mjs writes in place of this one.
 *
 * @returns {import('astro').AstroIntegration}
 */
export default function teestaVersions() {
	return {
		name: 'teesta-versions',
		hooks: {
			'astro:config:setup': ({ injectRoute }) => {
				if (base !== '/') return;
				injectRoute({ pattern: '/versions.json', entrypoint: './src/integrations/versions.json.js' });
			},
		},
	};
}
