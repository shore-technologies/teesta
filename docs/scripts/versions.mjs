// Names the versions of the documentation that the site carries:
//
//   git ls-remote --tags --refs origin 'v*' | sed 's#.*refs/tags/##' | node scripts/versions.mjs site.json
//
// The site carries the canary and every release of the repository, read as
// tags on standard input, except the versions that site.json hides. Prints
// one line per version, the default first:
//
//   VERSION <TAB> BRANCH
//
// BRANCH is the branch whose publish workflow signed the documentation image
// of the version: main for the canary, the release branch of its line for a
// release. Exit status 1 when site.json is not valid or its default version
// is not among the versions.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { compareVersions } from './site.mjs';

const release = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

/**
 * The branch that publishes a version: release/0.X.0 carries the versions
 * 0.X.*, and release/N.0.0 carries N.*.* from 1.0 on, as
 * .github/release/plan.sh has it.
 *
 * @param {string} version
 */
export function branchOf(version) {
	if (version === 'canary') return 'main';
	const match = release.exec(version);
	if (!match) throw new Error(`${JSON.stringify(version)} is not a release`);
	return match[1] === '0' ? `release/0.${match[2]}.0` : `release/${match[1]}.0.0`;
}

/**
 * @param {string[]} tags The tags of the repository.
 * @param {unknown} config The content of site.json.
 */
export function siteVersions(tags, config) {
	if (typeof config !== 'object' || config === null || Array.isArray(config)) throw new Error('site.json is not an object');
	const { default: defaultVersion, hidden = [], ...rest } = /** @type {Record<string, unknown>} */ (config);
	const unknown = Object.keys(rest);
	if (unknown.length > 0) throw new Error(`site.json has the unknown key ${unknown.map((key) => JSON.stringify(key)).join(', ')}`);
	if (typeof defaultVersion !== 'string' || (defaultVersion !== 'canary' && !release.test(defaultVersion))) {
		throw new Error(`site.json: "default" is ${JSON.stringify(defaultVersion)}, not "canary" or a release such as "0.1.0"`);
	}
	if (!Array.isArray(hidden) || hidden.some((version) => typeof version !== 'string' || !release.test(version))) {
		throw new Error('site.json: "hidden" is not a list of releases such as "0.1.0"');
	}
	if (hidden.includes(defaultVersion)) throw new Error(`site.json hides its default version ${defaultVersion}`);

	const releases = new Set(
		tags
			.map((tag) => tag.trim())
			.filter((tag) => tag.startsWith('v') && release.test(tag.slice(1)))
			.map((tag) => tag.slice(1))
			.filter((version) => !hidden.includes(version)),
	);
	const versions = ['canary', ...releases].sort(compareVersions);
	if (!versions.includes(defaultVersion)) {
		throw new Error(`site.json: the default version ${defaultVersion} is not a release of the repository`);
	}
	return [defaultVersion, ...versions.filter((version) => version !== defaultVersion)].map((version) => ({
		version,
		branch: branchOf(version),
	}));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
	const file = process.argv[2];
	if (!file || process.argv.length !== 3) {
		console.error('Usage: node scripts/versions.mjs site.json < TAGS');
		process.exit(2);
	}
	try {
		const tags = readFileSync(0, 'utf8').split('\n');
		for (const { version, branch } of siteVersions(tags, JSON.parse(readFileSync(file, 'utf8')))) {
			console.log(`${version}\t${branch}`);
		}
	} catch (error) {
		console.error(error instanceof Error ? error.message : error);
		process.exit(1);
	}
}
