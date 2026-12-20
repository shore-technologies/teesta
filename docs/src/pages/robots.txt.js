// robots.txt tells a crawler where the sitemap is. A preview build names no
// sitemap: its pages ask not to be indexed, and a crawler has to be allowed
// to read a page to see that.
export function GET({ site }) {
	const lines = ['User-agent: *', 'Disallow:'];
	if (process.env.TEESTA_DOCS_PREVIEW !== '1') {
		lines.push('', `Sitemap: ${new URL('/sitemap-index.xml', site).href}`);
	}
	return new Response(lines.join('\n') + '\n', {
		headers: { 'Content-Type': 'text/plain; charset=utf-8' },
	});
}
