// Asks a running site what a reader's browser asks, and checks the answers:
//
//   node scripts/check-site.mjs http://127.0.0.1:8080
//
// Reads /versions.json and checks for every version that its pages are where
// the list says, that they are the pages of that version, that the default
// version is at the root and that its address under /v/ leads there, and that
// a page that a version does not have gets the 404 page of that version.
// Exit status 1 when an answer is not the expected one.
const origin = (process.argv[2] ?? '').replace(/\/+$/, '');
if (!origin || process.argv.length !== 3) {
	console.error('Usage: node scripts/check-site.mjs URL');
	process.exit(2);
}

let failures = 0;

/**
 * @param {boolean} ok
 * @param {string} what
 */
function check(ok, what) {
	console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`);
	if (!ok) failures++;
}

/** @param {string} address */
const get = (address) => fetch(origin + address, { redirect: 'manual' });

/** The version that a page says it documents. @param {string} html */
const pageVersion = (html) => /data-version-status data-version="([^"]+)"/.exec(html)?.[1];
/** The base that a page was built for. @param {string} html */
const pageBase = (html) => /data-version-status data-version="[^"]+" data-base="([^"]+)"/.exec(html)?.[1];

const response = await get('/versions.json');
check(response.status === 200, `/versions.json answers 200 (${response.status})`);
const site = response.status === 200 ? await response.json() : { versions: [] };
check(Array.isArray(site.versions) && site.versions.length > 0, `the site lists ${site.versions?.length ?? 0} version(s)`);
const defaults = site.versions.filter((/** @type {any} */ version) => version.path === '/');
check(defaults.length === 1 && defaults[0].version === site.default, `the default version ${site.default} is the one at /`);

for (const { version, path } of site.versions) {
	for (const page of ['', 'install/', 'project/roadmap/']) {
		const answer = await get(path + page);
		const html = answer.status === 200 ? await answer.text() : '';
		check(
			answer.status === 200 && pageVersion(html) === version && pageBase(html) === path,
			`${path}${page} is a page of ${version} for ${path} (${answer.status}, ${pageVersion(html)}, ${pageBase(html)})`,
		);
		const indexed = !/<meta name="robots" content="noindex"/.test(html);
		check(indexed === (path === '/'), `${path}${page} ${path === '/' ? 'can be indexed' : 'asks not to be indexed'}`);
	}

	const versioned = `/v/${version}/`;
	if (path === '/') {
		// One page, one address: the default version is not read under /v/.
		for (const [from, to] of [
			[versioned, '/'],
			[`/v/${version}`, '/'],
			[`${versioned}sign/identity/`, '/sign/identity/'],
			[`${versioned}_astro/x.css`, '/_astro/x.css'],
		]) {
			const answer = await get(from);
			check(answer.status === 302 && answer.headers.get('location') === to, `${from} leads to ${to} (${answer.status} ${answer.headers.get('location')})`);
		}
	}

	const missing = await get(`${path}no-such-page/`);
	const html = await missing.text();
	check(missing.status === 404 && pageVersion(html) === version && pageBase(html) === path, `${path}no-such-page/ gets the 404 page of ${version} (${missing.status}, ${pageVersion(html)})`);

	const script = await get(`${path}install.sh`);
	check(
		script.status === 200 && (script.headers.get('content-type') ?? '').startsWith('text/plain') && script.headers.get('cache-control') === 'no-cache',
		`${path}install.sh is served as text and not cached (${script.status}, ${script.headers.get('content-type')})`,
	);

	// A file with a content hash in its name is kept by a browser.
	const page = await (await get(path)).text();
	const asset = new RegExp(`"(${path.replaceAll('.', '\\.')}_astro/[^"]+\\.css)"`).exec(page)?.[1];
	const style = asset ? await get(asset) : undefined;
	check(style?.status === 200 && (style.headers.get('cache-control') ?? '').includes('immutable'), `${asset ?? `a style sheet of ${path}`} is served as immutable`);
}

const unknown = await get('/v/9.9.9/');
check(unknown.status === 404, `/v/9.9.9/, a version that the site does not have, answers 404 (${unknown.status})`);

const robots = await get('/robots.txt');
check(robots.status === 200 && /^Sitemap: .+\/sitemap-index\.xml$/m.test(await robots.text()), '/robots.txt names the sitemap');

if (failures > 0) {
	console.error(`${failures} check(s) failed`);
	process.exit(1);
}
