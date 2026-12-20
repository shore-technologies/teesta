// Finds addresses in built pages that ignore the base of the build:
//
//   node scripts/check-base.mjs DIR BASE [SITE]
//
// The copy of a version is served under /v/<version>/. A link, a picture or a
// script of such a page that starts at the root of the site would lead into
// another version, so every address of the pages that starts with "/" has to
// start with BASE, and every full address of SITE with SITE and BASE. Exit
// status 1 when one does not.
import { readdirSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const attribute = /\s(?:href|src|poster|action|srcset|data-pagefind-[a-z-]+|content)="([^"]*)"/g;

/**
 * The addresses of the HTML files under a directory that start at the root
 * of the site but not with the base, as "file: address" lines.
 *
 * @param {string} dir
 * @param {string} base
 * @param {string} [site] The address of the site, such as https://teesta.io
 */
export function checkBase(dir, base, site) {
	const origin = site?.replace(/\/+$/, '');
	/** @type {string[]} */
	const stray = [];
	for (const entry of readdirSync(dir, { recursive: true, withFileTypes: true })) {
		if (!entry.isFile() || !entry.name.endsWith('.html')) continue;
		const file = path.join(entry.parentPath, entry.name);
		const html = readFileSync(file, 'utf8');
		for (const [, value] of html.matchAll(attribute)) {
			// srcset holds several addresses, each followed by a size.
			for (const address of value.split(',').map((part) => part.trim().split(/\s+/)[0])) {
				const local = origin && address.startsWith(`${origin}/`) ? address.slice(origin.length) : address;
				if (!local.startsWith('/') || local.startsWith('//')) continue;
				if (!local.startsWith(base)) stray.push(`${path.relative(dir, file)}: ${address}`);
			}
		}
	}
	return stray;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
	const [dir, base, site] = process.argv.slice(2);
	if (!dir || !base || process.argv.length > 5) {
		console.error('Usage: node scripts/check-base.mjs DIR BASE [SITE]');
		process.exit(2);
	}
	const stray = checkBase(dir, base, site);
	for (const line of stray) console.error(line);
	if (stray.length > 0) {
		console.error(`${stray.length} address(es) do not start with ${base}`);
		process.exit(1);
	}
}
