// The list of versions of a build that is served on its own, as the dev
// server and a preview do: the version of the build, at the root. It has the
// form of the list that scripts/site.mjs writes for a site.
import { channel } from '../../scripts/site.mjs';
import { version } from '../data/build.mjs';

export function GET() {
	const list = {
		default: version,
		versions: [{ version, channel: channel(version), path: '/' }],
	};
	return new Response(JSON.stringify(list, null, '\t') + '\n', {
		headers: { 'Content-Type': 'application/json; charset=utf-8' },
	});
}
