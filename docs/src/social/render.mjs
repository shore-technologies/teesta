// @ts-check
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import sharp from 'sharp';
import { cardHeight, cardWidth } from './paths.mjs';

// The build runs in the directory of the site.
const assets = resolve(process.cwd(), 'assets');
const fonts = {
	regular: resolve(assets, 'fonts/Inter-Regular.ttf'),
	bold: resolve(assets, 'fonts/Inter-Bold.ttf'),
};

// The text stands left of the mark, between the name and the lower edge.
const column = { left: 80, width: 640, top: 170, bottom: 550 };
const gap = 36;

// A title stands on one line: one that is too wide at the full size is drawn
// smaller, down to the smallest size, and only then wraps.
const titleSize = { full: 64, smallest: 48, step: 2 };

// The characters that the Latin subset of the font holds. A character
// outside it would be drawn with a font of the machine that builds the site,
// or not at all.
const drawable = /^[\u0020-\u007E\u00A0-\u00FF\u2013\u2014\u2018\u2019\u201C\u201D\u2026]*$/;

/** @type {Promise<Buffer> | undefined} */
let ground;

/** @param {string} text */
function escape(text) {
	return text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

/**
 * A block of wrapped text as a picture.
 *
 * @param {string} text
 * @param {{ file: string, weight: number, size: number, colour: string, spacing: number }} style
 * @param {{ wrap: boolean }} [options]
 */
async function block(text, style, { wrap } = { wrap: true }) {
	const markup = `<span foreground="${style.colour}" font_weight="${style.weight}" font_size="${style.size}pt">${escape(text)}</span>`;
	const { data, info } = await sharp({
		text: {
			text: markup,
			font: 'Inter',
			fontfile: style.file,
			...(wrap ? { width: column.width } : {}),
			spacing: style.spacing,
			dpi: 72,
			rgba: true,
		},
	})
		.png()
		.toBuffer({ resolveWithObject: true });
	return { data, width: info.width, height: info.height };
}

/**
 * The title at the largest size at which it stands on one line.
 *
 * @param {string} title
 */
async function titleBlock(title) {
	const style = { file: fonts.bold, weight: 700, colour: '#F4F4E9', spacing: 6 };
	for (let size = titleSize.full; size >= titleSize.smallest; size -= titleSize.step) {
		const line = await block(title, { ...style, size }, { wrap: false });
		if (line.width <= column.width) {
			return line;
		}
	}
	return block(title, { ...style, size: titleSize.smallest });
}

/**
 * The picture that a link to a page of the documentation shows when it is
 * shared: the title and the description of the page on the ground of
 * assets/social-page.svg.
 *
 * @param {{ title: string, description: string }} page
 */
export async function renderPageCard({ title, description }) {
	for (const text of [title, description]) {
		if (!drawable.test(text)) {
			throw new Error(`The picture of a shared link cannot show "${text}": it has a character outside the Latin subset of the font.`);
		}
	}
	ground ??= readFile(resolve(assets, 'social-page.svg')).then((svg) =>
		sharp(svg, { density: 72 }).resize(cardWidth, cardHeight).png().toBuffer(),
	);
	const heading = await titleBlock(title);
	const summary = await block(description, { file: fonts.regular, weight: 400, size: 28, colour: '#B8D7D1', spacing: 10 });
	const height = heading.height + gap + summary.height;
	if (height > column.bottom - column.top) {
		throw new Error(`The title and the description of "${title}" do not fit the picture of a shared link; shorten them.`);
	}
	const top = Math.round(column.top + (column.bottom - column.top - height) / 2);
	return sharp(await ground)
		.composite([
			{ input: heading.data, left: column.left, top },
			{ input: summary.data, left: column.left, top: top + heading.height + gap },
		])
		.png({ compressionLevel: 9 })
		.toBuffer();
}
