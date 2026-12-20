// Lays the pages of one or more versions of the documentation out as a site:
//
//   node scripts/site.mjs --default VERSION --out DIR PAGES...
//
// PAGES is a directory that scripts/pages.mjs wrote, or the pages of an image
// that Dockerfile built: the pages of one version for the root of a site, and
// the same pages for /v/<version>/ in its directory v/<version>/.
//
//   DIR/html/                 the pages of the default version
//   DIR/html/v/<version>/     the pages of every version
//   DIR/html/versions.json    the versions, which the selector in the header
//                             of every page reads
//   DIR/redirects.conf        for nginx: /v/<default>/... leads to /...
//
// The default version is read at the root of the site, so its address under
// /v/ is a redirect: one page has one address.
import { cpSync, existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const versionPattern = /^(canary|(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-rc\.([1-9]\d*))?)$/;

/**
 * canary, rc or release.
 *
 * @param {string} version
 */
export function channel(version) {
	if (version === 'canary') return 'canary';
	return version.includes('-rc.') ? 'rc' : 'release';
}

/**
 * Orders versions as the selector lists them: the newest release first, a
 * release candidate after the release it leads to, the canary last.
 *
 * @param {string} a
 * @param {string} b
 */
export function compareVersions(a, b) {
	if (a === b) return 0;
	if (a === 'canary') return 1;
	if (b === 'canary') return -1;
	const parse = (/** @type {string} */ version) => {
		const match = versionPattern.exec(version);
		if (!match) throw new Error(`${JSON.stringify(version)} is not a version`);
		// A release sorts as a release candidate without end.
		return [Number(match[2]), Number(match[3]), Number(match[4]), match[6] ? Number(match[6]) : Infinity];
	};
	const [left, right] = [parse(a), parse(b)];
	for (let index = 0; index < left.length; index++) {
		if (left[index] !== right[index]) return right[index] - left[index];
	}
	return 0;
}

/**
 * The version of a directory of pages: the name of the one directory under
 * its v/.
 *
 * @param {string} pages
 */
export function pagesVersion(pages) {
	const versioned = path.join(pages, 'v');
	const names = existsSync(versioned)
		? readdirSync(versioned, { withFileTypes: true })
				.filter((entry) => entry.isDirectory())
				.map((entry) => entry.name)
		: [];
	if (names.length !== 1) {
		throw new Error(`${pages} holds the pages of ${names.length} versions under v/, not of one`);
	}
	const [version] = names;
	if (!versionPattern.test(version)) throw new Error(`${pages}: ${JSON.stringify(version)} is not a version`);
	for (const page of [path.join(pages, 'index.html'), path.join(versioned, version, 'index.html')]) {
		if (!existsSync(page)) throw new Error(`${page} is missing`);
	}
	return version;
}

/**
 * What nginx is told: the address of the default version under /v/ leads to
 * the root. The default changes with time, so the redirect is a temporary one.
 *
 * @param {string} version The default version.
 */
export function redirects(version) {
	const escaped = version.replaceAll('.', '\\.');
	return [
		`# Written by docs/scripts/site.mjs. ${version} is the default version of the`,
		'# site and is read at its root.',
		`location = /v/${version} {`,
		'\treturn 302 /;',
		'}',
		`location ^~ /v/${version}/ {`,
		`\trewrite ^/v/${escaped}/(.*)$ /$1 redirect;`,
		'}',
		'',
	].join('\n');
}

/**
 * @param {{ defaultVersion: string, out: string, pages: string[] }} options
 */
export function assemble({ defaultVersion, out, pages }) {
	if (!versionPattern.test(defaultVersion)) throw new Error(`${JSON.stringify(defaultVersion)} is not a version`);
	/** @type {Map<string, string>} */
	const sources = new Map();
	for (const directory of pages) {
		const version = pagesVersion(directory);
		if (sources.has(version)) throw new Error(`${directory} and ${sources.get(version)} both hold the pages of ${version}`);
		sources.set(version, directory);
	}
	const root = sources.get(defaultVersion);
	if (!root) {
		throw new Error(`the default version ${defaultVersion} is not among the versions of the site: ${[...sources.keys()].join(', ')}`);
	}

	const html = path.join(out, 'html');
	rmSync(html, { recursive: true, force: true });
	mkdirSync(html, { recursive: true });
	// The pages of the default version, without its v/ and without the list
	// of the site that they came from.
	for (const entry of readdirSync(root)) {
		if (entry === 'v' || entry === 'versions.json') continue;
		cpSync(path.join(root, entry), path.join(html, entry), { recursive: true });
	}
	const versions = [...sources.keys()].sort(compareVersions);
	for (const version of versions) {
		cpSync(path.join(/** @type {string} */ (sources.get(version)), 'v', version), path.join(html, 'v', version), { recursive: true });
	}

	const list = {
		default: defaultVersion,
		versions: versions.map((version) => ({
			version,
			channel: channel(version),
			path: version === defaultVersion ? '/' : `/v/${version}/`,
		})),
	};
	writeFileSync(path.join(html, 'versions.json'), JSON.stringify(list, null, '\t') + '\n');
	writeFileSync(path.join(out, 'redirects.conf'), redirects(defaultVersion));
	return list;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
	const args = process.argv.slice(2);
	/** @type {{ defaultVersion?: string, out?: string, pages: string[] }} */
	const options = { pages: [] };
	while (args.length > 0) {
		const arg = /** @type {string} */ (args.shift());
		if (arg === '--default') options.defaultVersion = args.shift();
		else if (arg === '--out') options.out = args.shift();
		else if (arg.startsWith('-')) {
			console.error(`unknown option ${arg}`);
			process.exit(2);
		} else options.pages.push(arg);
	}
	if (!options.defaultVersion || !options.out || options.pages.length === 0) {
		console.error('Usage: node scripts/site.mjs --default VERSION --out DIR PAGES...');
		process.exit(2);
	}
	try {
		const list = assemble({ defaultVersion: options.defaultVersion, out: options.out, pages: options.pages });
		for (const { version, path: address } of list.versions) console.log(`${version}\t${address}`);
	} catch (error) {
		console.error(error instanceof Error ? error.message : error);
		process.exit(1);
	}
}
