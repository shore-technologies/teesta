// Renders the pictures that other sites and devices show for the site: the
// card of a shared link and the icons for browsers and home screens without
// support for an SVG icon. Run it with `npm run share-images` when the logo
// or assets/social-card.svg changes; the results are committed.
import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import sharp from 'sharp';

const docs = fileURLToPath(new URL('..', import.meta.url));
const output = process.env.SHARE_IMAGES_DIR || `${docs}public`;

/**
 * The mark as a square PNG.
 *
 * @param {Buffer} svg
 * @param {number} size
 */
function mark(svg, size) {
	return sharp(svg, { density: 300 })
		.resize(size, size, { fit: 'contain', background: { r: 0, g: 0, b: 0, alpha: 0 } })
		.png({ compressionLevel: 9 })
		.toBuffer();
}

/**
 * An ICO file that holds square PNG pictures.
 *
 * @param {{ size: number, png: Buffer }[]} pictures
 */
function ico(pictures) {
	const header = Buffer.alloc(6 + 16 * pictures.length);
	header.writeUInt16LE(1, 2);
	header.writeUInt16LE(pictures.length, 4);
	let offset = header.length;
	pictures.forEach(({ size, png }, index) => {
		const entry = 6 + 16 * index;
		header.writeUInt8(size, entry);
		header.writeUInt8(size, entry + 1);
		header.writeUInt16LE(1, entry + 4);
		header.writeUInt16LE(32, entry + 6);
		header.writeUInt32LE(png.length, entry + 8);
		header.writeUInt32LE(offset, entry + 12);
		offset += png.length;
	});
	return Buffer.concat([header, ...pictures.map(({ png }) => png)]);
}

const card = await readFile(`${docs}assets/social-card.svg`);
const logo = await readFile(`${docs}public/favicon.svg`);

// The card of a shared link: 1200 by 630, the size that the sharing platforms
// ask for.
await sharp(card, { density: 72 })
	.resize(1200, 630)
	.png({ compressionLevel: 9 })
	.toFile(`${output}/social-card.png`);

// The icon of a home screen. It has no transparent parts, because a device
// fills them with black.
const inner = await mark(logo, 148);
await sharp({ create: { width: 180, height: 180, channels: 3, background: '#F4F4E9' } })
	.composite([{ input: inner }])
	.removeAlpha()
	.png({ compressionLevel: 9 })
	.toFile(`${output}/apple-touch-icon.png`);

// The icon for a browser that takes no SVG icon.
const sizes = [16, 32, 48];
const pictures = await Promise.all(sizes.map(async (size) => ({ size, png: await mark(logo, size) })));
await writeFile(`${output}/favicon.ico`, ico(pictures));
