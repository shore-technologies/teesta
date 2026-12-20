// robots.txt tells a crawler where the sitemap is. A preview build and the
// copy of a version under /v/<version>/ name no sitemap: their pages ask not
// to be indexed, and a crawler has to be allowed to read a page to see that.
import { base, preview } from '../data/build.mjs';

export function GET({ site }) {
	const lines = ['User-agent: *', 'Disallow:'];
	if (!preview && base === '/') {
		lines.push('', `Sitemap: ${new URL('/sitemap-index.xml', site).href}`);
	}
	return new Response(lines.join('\n') + '\n', {
		headers: { 'Content-Type': 'text/plain; charset=utf-8' },
	});
}
