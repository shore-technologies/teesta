// @ts-check

/**
 * Adds the page /social-previews/, which shows for every page of the site
 * what a link to it carries when it is shared: the picture, the title and
 * the description. The dev server has the page, and a build has it when
 * `enabled` is set, as a preview build does. The published site has none.
 *
 * @param {{ enabled?: boolean }} [options]
 * @returns {import('astro').AstroIntegration}
 */
export default function teestaSocialPreviews({ enabled = false } = {}) {
	return {
		name: 'teesta-social-previews',
		hooks: {
			'astro:config:setup': ({ command, injectRoute }) => {
				if (command !== 'dev' && !enabled) return;
				injectRoute({ pattern: '/social-previews', entrypoint: './src/review/SocialPreviews.astro' });
			},
		},
	};
}
