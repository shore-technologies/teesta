// @ts-check
import { base, withBase } from '../data/build.mjs';

// The pages link to each other from the root of the site: "/sign/identity/".
// The copy of a version is served under "/v/<version>/", so its links get
// that path in front of them.
function baseLinks() {
	return {
		name: 'teesta-base-links',
		element: {
			filter: ['a'],
			/**
			 * @param {any} node
			 * @param {any} ctx
			 */
			visit(node, ctx) {
				const href = node.properties?.href;
				if (typeof href !== 'string') return;
				const based = withBase(href);
				if (based !== href) ctx.setProperty(node, 'href', based);
			},
		},
	};
}

/**
 * Registers the plugin with the Markdown plugins of the site when the build
 * has a base other than the root.
 *
 * @returns {import('astro').AstroIntegration}
 */
export default function teestaBaseLinks() {
	return {
		name: 'teesta-base-links',
		hooks: {
			'astro:config:setup': ({ config }) => {
				if (base === '/') return;
				const processor = /** @type {any} */ (config.markdown?.processor);
				if (processor?.name !== 'satteri' || !Array.isArray(processor.options?.hastPlugins)) {
					throw new Error('teesta-base-links supports the satteri Markdown processor only');
				}
				processor.options.hastPlugins.push(baseLinks);
			},
		},
	};
}
