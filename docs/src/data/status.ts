// The version status of the pages. VersionStatus.astro shows it in the header
// of every page, as a circle and the version, and StatusNotice.astro states it
// in one line at the top of the landing page.
//
// The status follows the version that the build documents, which the release
// pipeline names; see build.mjs. The documentation of `main` is the canary:
// its status is a warning, in yellow, for as long as it is read. The
// documentation of a release is green, and its landing page announces the
// release for `announcedDays` days.
import { released, stable, version, withBase } from './build.mjs';

export interface Status {
	// canary: the canary or a release candidate. release: a release.
	kind: 'canary' | 'release';
	// What the header shows beside the circle.
	version: string;
	// Where the link of the notice and the link under the list of versions
	// lead, and what the latter is called.
	href: string;
	more: string;
	// What the header item says to a pointer that rests on it.
	summary: string;
	// The line of the landing page: a sentence and a link after it. null
	// when the announcement of a release is over.
	notice: { text: string; link: string; until?: string } | null;
}

// How long the landing page of a release announces it.
export const announcedDays = 60;

const repository = 'https://github.com/shore-technologies/teesta';

// The last day of the announcement, as YYYY-MM-DD.
const announcedUntil = new Date(Date.parse(`${released}T00:00:00Z`) + announcedDays * 24 * 60 * 60 * 1000)
	.toISOString()
	.slice(0, 10);

// The end of the day that a date names, in UTC.
const endOf = (day: string) => Date.parse(`${day}T23:59:59Z`);

export const status: Status = stable
	? {
			kind: 'release',
			version,
			href: `${repository}/releases/tag/v${version}`,
			more: 'Release notes',
			summary: `The documentation of TEESTA ${version}.`,
			notice:
				Date.now() <= endOf(announcedUntil)
					? { text: `TEESTA ${version} is available.`, link: 'See the release notes', until: announcedUntil }
					: null,
		}
	: {
			kind: 'canary',
			version,
			href: withBase('/project/roadmap/'),
			more: 'Roadmap',
			summary: 'Unstable software: use at your own risk. See the roadmap.',
			notice: { text: 'Unstable software: use at your own risk.', link: 'See the roadmap' },
		};
