// Adds to every page the picture that a link to it shows when it is shared.
// Starlight writes the title, the description and the address of the page;
// a sharing platform fetches the picture on its own, so the tags carry its
// full address.
import { defineRouteMiddleware } from '@astrojs/starlight/route-data';
import { getCollection } from 'astro:content';
import { withBase } from './data/build.mjs';
import { cardHeight, cardWidth, hasPageCard, pageCard, pageCardAlt, siteCard, siteCardAlt } from './social/paths.mjs';

let pageTitlesPromise;

function pageHref(id) {
	const slug = id === 'index' ? '' : id.replace(/\/index$/, '');
	return withBase(slug ? `/${slug}/` : '/');
}

function hasCustomPaginationLabel(value) {
	return typeof value === 'string' || (typeof value === 'object' && value !== null && typeof value.label === 'string');
}

function destinationTitle(link, pageTitles, site) {
	if (!link) return undefined;
	const href = new URL(link.href, site);
	return pageTitles.get(href.pathname);
}

export const onRequest = defineRouteMiddleware(async (context) => {
	const route = context.locals.starlightRoute;
	const own = hasPageCard(route.entry);
	const card = new URL(withBase(own ? pageCard(route.entry.id) : siteCard), context.site).href;
	const alt = own ? pageCardAlt(route.entry.data.title, route.entry.data.description) : siteCardAlt;
	pageTitlesPromise ??= getCollection('docs').then((pages) => new Map(pages.map((page) => [pageHref(page.id), page.data.title])));
	const pageTitles = await pageTitlesPromise;
	for (const direction of ['prev', 'next']) {
		const link = route.pagination[direction];
		if (hasCustomPaginationLabel(route.entry.data[direction])) continue;
		const title = destinationTitle(link, pageTitles, context.site);
		if (title) link.label = title;
	}
	route.head.push(
		{ tag: 'meta', attrs: { property: 'og:image', content: card } },
		{ tag: 'meta', attrs: { property: 'og:image:type', content: 'image/png' } },
		{ tag: 'meta', attrs: { property: 'og:image:width', content: String(cardWidth) } },
		{ tag: 'meta', attrs: { property: 'og:image:height', content: String(cardHeight) } },
		{ tag: 'meta', attrs: { property: 'og:image:alt', content: alt } },
		{ tag: 'meta', attrs: { name: 'twitter:image', content: card } },
		{ tag: 'meta', attrs: { name: 'twitter:image:alt', content: alt } },
	);
});
