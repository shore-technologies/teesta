// Tests of scripts/site.mjs, scripts/versions.mjs and scripts/check-base.mjs:
// `npm test`.
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { checkBase } from './check-base.mjs';
import { assemble, channel, compareVersions, pagesVersion, redirects } from './site.mjs';
import { branchOf, siteVersions } from './versions.mjs';

/**
 * Pages as scripts/pages.mjs writes them: one page for the root of a site
 * and one for /v/<version>/, each naming its version and its base.
 *
 * @param {string} dir
 * @param {string} version
 */
function pages(dir, version) {
	const root = path.join(dir, `pages-${version}`);
	for (const [directory, base] of [
		[root, '/'],
		[path.join(root, 'v', version), `/v/${version}/`],
	]) {
		mkdirSync(path.join(directory, 'install'), { recursive: true });
		writeFileSync(path.join(directory, 'index.html'), `<a href="${base}install/">${version}</a>\n`);
		writeFileSync(path.join(directory, 'install', 'index.html'), `<a href="${base}">${version}</a>\n`);
	}
	return root;
}

/** @param {(dir: string) => void} run */
function inTemporaryDirectory(run) {
	const dir = mkdtempSync(path.join(tmpdir(), 'teesta-site-'));
	try {
		run(dir);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
}

test('the selector lists the newest release first and the canary last', () => {
	const versions = ['canary', '0.1.0', '0.10.0', '0.2.1', '1.0.0-rc.2', '1.0.0', '0.2.0', '1.0.0-rc.10'];
	assert.deepEqual(versions.sort(compareVersions), ['1.0.0', '1.0.0-rc.10', '1.0.0-rc.2', '0.10.0', '0.2.1', '0.2.0', '0.1.0', 'canary']);
	assert.equal(channel('canary'), 'canary');
	assert.equal(channel('0.1.0'), 'release');
	assert.equal(channel('0.1.0-rc.1'), 'rc');
});

test('the default version is at the root and every version under /v/', () => {
	inTemporaryDirectory((dir) => {
		const out = path.join(dir, 'site');
		const list = assemble({ defaultVersion: 'canary', out, pages: [pages(dir, '0.1.0'), pages(dir, 'canary')] });
		assert.deepEqual(list, {
			default: 'canary',
			versions: [
				{ version: '0.1.0', channel: 'release', path: '/v/0.1.0/' },
				{ version: 'canary', channel: 'canary', path: '/' },
			],
		});
		assert.deepEqual(JSON.parse(readFileSync(path.join(out, 'html', 'versions.json'), 'utf8')), list);
		assert.equal(readFileSync(path.join(out, 'html', 'index.html'), 'utf8'), '<a href="/install/">canary</a>\n');
		assert.equal(readFileSync(path.join(out, 'html', 'v', '0.1.0', 'index.html'), 'utf8'), '<a href="/v/0.1.0/install/">0.1.0</a>\n');
		assert.equal(readFileSync(path.join(out, 'html', 'v', 'canary', 'install', 'index.html'), 'utf8'), '<a href="/v/canary/">canary</a>\n');
		assert.equal(readFileSync(path.join(out, 'redirects.conf'), 'utf8'), redirects('canary'));
	});
});

test('the default version can be a release, and the canary moves under /v/', () => {
	inTemporaryDirectory((dir) => {
		const out = path.join(dir, 'site');
		const list = assemble({ defaultVersion: '0.1.0', out, pages: [pages(dir, 'canary'), pages(dir, '0.1.0')] });
		assert.deepEqual(
			list.versions.map((version) => version.path),
			['/', '/v/canary/'],
		);
		assert.equal(readFileSync(path.join(out, 'html', 'index.html'), 'utf8'), '<a href="/install/">0.1.0</a>\n');
		assert.match(readFileSync(path.join(out, 'redirects.conf'), 'utf8'), /location \^~ \/v\/0\.1\.0\/ \{\n\trewrite \^\/v\/0\\\.1\\\.0\/\(\.\*\)\$ \/\$1 redirect;/);
	});
});

test('a site can be laid out again from the pages of a site', () => {
	inTemporaryDirectory((dir) => {
		const first = path.join(dir, 'first');
		assemble({ defaultVersion: '0.1.0', out: first, pages: [pages(dir, '0.1.0')] });
		// The pages of an image of one version: its site, with versions.json.
		assert.equal(pagesVersion(path.join(first, 'html')), '0.1.0');
		const second = path.join(dir, 'second');
		assemble({ defaultVersion: 'canary', out: second, pages: [path.join(first, 'html'), pages(dir, 'canary')] });
		assert.equal(JSON.parse(readFileSync(path.join(second, 'html', 'versions.json'), 'utf8')).default, 'canary');
		assert.ok(existsSync(path.join(second, 'html', 'v', '0.1.0', 'install', 'index.html')));
	});
});

test('a layout without its default version, with a version twice or with pages of no version fails', () => {
	inTemporaryDirectory((dir) => {
		const out = path.join(dir, 'site');
		const canary = pages(dir, 'canary');
		assert.throws(() => assemble({ defaultVersion: '0.1.0', out, pages: [canary] }), /the default version 0\.1\.0 is not among the versions/);
		assert.throws(() => assemble({ defaultVersion: 'canary', out, pages: [canary, canary] }), /both hold the pages of canary/);
		assert.throws(() => assemble({ defaultVersion: 'latest', out, pages: [canary] }), /"latest" is not a version/);
		const empty = path.join(dir, 'empty');
		mkdirSync(empty);
		assert.throws(() => assemble({ defaultVersion: 'canary', out, pages: [empty] }), /holds the pages of 0 versions/);
		mkdirSync(path.join(canary, 'v', '..evil'), { recursive: true });
		assert.throws(() => assemble({ defaultVersion: 'canary', out, pages: [canary] }), /holds the pages of 2 versions/);
	});
});

test('an address that ignores the base of the pages is found', () => {
	inTemporaryDirectory((dir) => {
		writeFileSync(
			path.join(dir, 'index.html'),
			[
				'<a href="/v/0.1.0/install/">in the version</a>',
				'<a href="/install/">at the root</a>',
				'<a href="https://example.net/install/">another site</a>',
				'<a href="#top">this page</a>',
				'<img src="/v/0.1.0/_astro/a.png" srcset="/v/0.1.0/_astro/a.png 1x, /_astro/b.png 2x">',
				'<link rel="canonical" href="https://teesta.io/sign/">',
				'<meta property="og:image" content="https://teesta.io/v/0.1.0/cards/sign.png">',
			].join('\n'),
		);
		assert.deepEqual(checkBase(dir, '/v/0.1.0/', 'https://teesta.io'), [
			'index.html: /install/',
			'index.html: /_astro/b.png',
			'index.html: https://teesta.io/sign/',
		]);
		assert.deepEqual(checkBase(dir, '/', 'https://teesta.io'), []);
	});
});

test('the site carries the canary and every release, the default first', () => {
	const tags = ['canary', 'v0.1.0', 'v0.1.0-rc.1', 'v0.1.1', 'v0.2.0-rc.3', 'v1.2.0', 'nightly', 'v01.0.0', ''];
	assert.deepEqual(siteVersions(tags, { default: 'canary' }), [
		{ version: 'canary', branch: 'main' },
		{ version: '1.2.0', branch: 'release/1.0.0' },
		{ version: '0.1.1', branch: 'release/0.1.0' },
		{ version: '0.1.0', branch: 'release/0.1.0' },
	]);
	assert.deepEqual(
		siteVersions(tags, { default: '0.1.1', hidden: ['0.1.0'] }).map(({ version }) => version),
		['0.1.1', '1.2.0', 'canary'],
	);
	assert.deepEqual(siteVersions([], { default: 'canary', hidden: [] }), [{ version: 'canary', branch: 'main' }]);
	assert.equal(branchOf('0.12.3'), 'release/0.12.0');
	assert.equal(branchOf('2.4.1'), 'release/2.0.0');
});

test('a site.json that cannot be served fails', () => {
	const tags = ['v0.1.0'];
	assert.throws(() => siteVersions(tags, { default: '0.2.0' }), /the default version 0\.2\.0 is not a release of the repository/);
	assert.throws(() => siteVersions(tags, { default: '0.1.0', hidden: ['0.1.0'] }), /hides its default version/);
	assert.throws(() => siteVersions(tags, { default: 'latest' }), /"default" is "latest"/);
	assert.throws(() => siteVersions(tags, { default: '0.1.0-rc.1' }), /"default" is "0\.1\.0-rc\.1"/);
	assert.throws(() => siteVersions(tags, {}), /"default" is undefined/);
	assert.throws(() => siteVersions(tags, { default: 'canary', hidden: 'canary' }), /"hidden" is not a list/);
	assert.throws(() => siteVersions(tags, { default: 'canary', hidden: ['canary'] }), /"hidden" is not a list/);
	assert.throws(() => siteVersions(tags, { default: 'canary', versions: [] }), /unknown key "versions"/);
	assert.throws(() => siteVersions(tags, []), /not an object/);
});

test('the site.json of the repository is valid', () => {
	const config = JSON.parse(readFileSync(new URL('../site.json', import.meta.url), 'utf8'));
	// With the tag of its default version and of every version it hides.
	const tags = [config.default, ...(config.hidden ?? [])].filter((version) => version !== 'canary').map((version) => `v${version}`);
	assert.equal(siteVersions(tags, config)[0].version, config.default);
});
