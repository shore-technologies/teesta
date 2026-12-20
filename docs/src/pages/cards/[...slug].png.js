// Draws the picture that a link to a page of the documentation shows when it
// is shared, at /cards/<page>.png. The landing page shows
// public/social-card.png.
import { getCollection } from 'astro:content';
import { hasPageCard } from '../../social/paths.mjs';
import { renderPageCard } from '../../social/render.mjs';

export async function getStaticPaths() {
	const pages = await getCollection('docs');
	return pages.filter(hasPageCard).map((page) => ({
		params: { slug: page.id },
		props: { title: page.data.title, description: page.data.description },
	}));
}

export async function GET({ props }) {
	return new Response(await renderPageCard(props), {
		headers: { 'Content-Type': 'image/png' },
	});
}
