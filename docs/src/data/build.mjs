// @ts-check
// What a build of the site is told through its environment. The release
// pipeline sets these variables, see docs/README.md; without them the build is
// the canary documentation at the root of a site.
//
//   TEESTA_DOCS_VERSION   the version that the pages document: "canary", a
//                         release such as "0.1.0" or a release candidate
//   TEESTA_DOCS_RELEASED  the day of that release, as YYYY-MM-DD; the day of
//                         the build when it is not set
//   TEESTA_DOCS_BASE      the path that the pages are served under: "/", or
//                         "/v/<version>/" for the copy of a version
//   TEESTA_DOCS_SITE      the address of the site
//   TEESTA_DOCS_PREVIEW   "1" for a preview, which is not indexed

const versionPattern = /^(canary|(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-rc\.[1-9]\d*)?)$/;
const dayPattern = /^\d{4}-\d{2}-\d{2}$/;

/**
 * @param {string} name
 * @param {string} value
 * @param {string} expected
 * @returns {never}
 */
function invalid(name, value, expected) {
	throw new Error(`${name}=${JSON.stringify(value)} is not ${expected}`);
}

const givenVersion = (process.env.TEESTA_DOCS_VERSION || 'canary').replace(/^v/, '');
if (!versionPattern.test(givenVersion)) {
	invalid('TEESTA_DOCS_VERSION', givenVersion, '"canary", a version such as 0.1.0 or a release candidate such as 0.1.0-rc.1');
}

/** The version that the pages document. */
export const version = givenVersion;

/** Whether the version is a release: not the canary and not a release candidate. */
export const stable = /^\d+\.\d+\.\d+$/.test(version);

const givenDay = process.env.TEESTA_DOCS_RELEASED || new Date().toISOString().slice(0, 10);
if (!dayPattern.test(givenDay) || Number.isNaN(Date.parse(`${givenDay}T00:00:00Z`))) {
	invalid('TEESTA_DOCS_RELEASED', givenDay, 'a day as YYYY-MM-DD');
}

/** The day of the release, as YYYY-MM-DD. */
export const released = givenDay;

const givenBase = process.env.TEESTA_DOCS_BASE || '/';
if (givenBase !== '/' && givenBase !== `/v/${version}/`) {
	invalid('TEESTA_DOCS_BASE', givenBase, `"/" or "/v/${version}/"`);
}

/** The path that the pages are served under, with a slash at both ends. */
export const base = givenBase;

/** The address of the site. */
export const site = process.env.TEESTA_DOCS_SITE || 'https://teesta.io';

/** Whether the build is a preview. */
export const preview = process.env.TEESTA_DOCS_PREVIEW === '1';

/**
 * The address of a page or a file of the site under the base of the build:
 * "/project/roadmap/" is "/v/0.1.0/project/roadmap/" in the copy of 0.1.0.
 * An address of another site stays as it is.
 *
 * @param {string} path
 */
export function withBase(path) {
	if (!path.startsWith('/') || path.startsWith('//')) return path;
	return base + path.slice(1);
}
