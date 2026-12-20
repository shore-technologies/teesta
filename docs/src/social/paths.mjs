// @ts-check

// The picture that a shared link shows has a fixed size, the one that the
// sharing platforms ask for.
export const cardWidth = 1200;
export const cardHeight = 630;

// The picture of the landing page and of a page without content of its own,
// such as the 404 page. `npm run share-images` renders it.
export const siteCard = '/social-card.png';
export const siteCardAlt =
	'The TEESTA seedling, growing from a split teal seed, beside the name TEESTA and the line trusted execution images, built with care.';

/**
 * The address of the picture of a page of the documentation. The build draws
 * it from the title and the description of the page.
 *
 * @param {string} id The id of the page in the content collection, such as "sign/identity".
 */
export function pageCard(id) {
	return `/cards/${id}.png`;
}

/**
 * What the picture of a page shows, for a reader who cannot see it.
 *
 * @param {string} title
 * @param {string} description
 */
export function pageCardAlt(title, description) {
	return `${title}, a page of the TEESTA documentation. ${description}`;
}

/**
 * Whether a page has a picture of its own.
 *
 * @param {{ id: string, data: { template?: string, description?: string } } | undefined} entry
 */
export function hasPageCard(entry) {
	return entry !== undefined && entry.data.template !== 'splash' && Boolean(entry.data.description);
}
