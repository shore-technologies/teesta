// @ts-check
import GithubSlugger from 'github-slugger';

// One or more emoji and the space after them, at the start of a heading.
const leadingEmoji = /^(?:\p{Extended_Pictographic}|\p{Regional_Indicator}|[\uFE0F\u200D\u{1F3FB}-\u{1F3FF}])+\s*/u;

/**
 * The words of a heading, without the emoji in front of them.
 *
 * @param {string} text
 */
export function headingName(text) {
	return text.replace(leadingEmoji, '');
}

// Gives every heading the anchor of its words, so "## 🔏 Signing" has the
// anchor "signing". The plugins that collect the headings and link them keep
// an id that is already set.
function headingAnchors() {
	const slugger = new GithubSlugger();
	return {
		name: 'teesta-heading-anchors',
		element: {
			filter: ['h1', 'h2', 'h3', 'h4', 'h5', 'h6'],
			/**
			 * @param {any} node
			 * @param {any} ctx
			 */
			visit(node, ctx) {
				if (typeof node.properties?.id === 'string') return;
				ctx.setProperty(node, 'id', slugger.slug(headingName(ctx.textContent(node))));
			},
		},
	};
}

/**
 * Registers the plugin in front of the Markdown plugins of the site.
 *
 * @returns {import('astro').AstroIntegration}
 */
export default function teestaHeadingAnchors() {
	return {
		name: 'teesta-heading-anchors',
		hooks: {
			'astro:config:setup': ({ config }) => {
				const processor = /** @type {any} */ (config.markdown?.processor);
				if (processor?.name !== 'satteri' || !Array.isArray(processor.options?.hastPlugins)) {
					throw new Error('teesta-heading-anchors supports the satteri Markdown processor only');
				}
				processor.options.hastPlugins.unshift(headingAnchors);
			},
		},
	};
}
