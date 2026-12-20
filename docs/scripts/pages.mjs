// Builds the pages of one version of the documentation, twice:
//
//   node scripts/pages.mjs OUT
//
//   OUT/                 for the root of a site, where the default version is
//   OUT/v/<version>/     for /v/<version>/, where every other version is
//
// TEESTA_DOCS_VERSION names the version, "canary" without it; the other
// variables of src/data/build.mjs apply to both builds. scripts/site.mjs lays
// the pages of one or more versions out as a site.
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { checkBase } from './check-base.mjs';

const out = process.argv[2];
if (!out || process.argv.length !== 3) {
	console.error('Usage: node scripts/pages.mjs OUT');
	process.exit(2);
}

const docs = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const version = (process.env.TEESTA_DOCS_VERSION || 'canary').replace(/^v/, '');
const site = process.env.TEESTA_DOCS_SITE || 'https://teesta.io';

/**
 * @param {string} base
 * @param {string} outDir
 */
function build(base, outDir) {
	console.log(`\nBuilding the pages of ${version} for ${base} in ${outDir}`);
	const result = spawnSync('npx', ['astro', 'build', '--outDir', outDir], {
		cwd: docs,
		stdio: 'inherit',
		env: { ...process.env, TEESTA_DOCS_VERSION: version, TEESTA_DOCS_BASE: base },
	});
	if (result.status !== 0) process.exit(result.status ?? 1);
	const stray = checkBase(outDir, base, site);
	if (stray.length > 0) {
		console.error(`${stray.length} address(es) of the pages for ${base} do not start with it:`);
		for (const line of stray.slice(0, 40)) console.error(`  ${line}`);
		process.exit(1);
	}
}

const root = path.resolve(out);
// The build for the root empties its directory, so it comes first.
build('/', root);
build(`/v/${version}/`, path.join(root, 'v', version));
