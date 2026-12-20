// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';
import { base, preview, site, withBase } from './src/data/build.mjs';
import teestaBaseLinks from './src/integrations/base-links.mjs';
import teestaHeadingAnchors from './src/integrations/heading-anchors.mjs';
import teestaSocialPreviews from './src/integrations/social-previews.mjs';
import teestaVersions from './src/integrations/versions.mjs';

// src/data/build.mjs reads what the build is told through its environment.
// A preview build is served from another address than teesta.io: the notice
// of its landing page says that it is a preview. The copy of a version is
// served under /v/<version>/. Neither is for a search engine to index: the
// pages at the root of teesta.io are.
const indexed = !preview && base === '/';

// https://astro.build/config
export default defineConfig({
	site,
	base,
	output: 'static',
	integrations: [
		teestaHeadingAnchors(),
		teestaBaseLinks(),
		teestaSocialPreviews({ enabled: preview }),
		teestaVersions(),
		starlight({
			title: 'TEESTA',
			description:
				'TEESTA is a Packer-based build pipeline for trusted execution environment images. The teesta CLI builds the images, records their inputs and expected measurements, and signs and verifies the output.',
			logo: {
				src: './assets/logo.svg',
			},
			favicon: withBase('/favicon.svg'),
			social: [
				{
					icon: 'github',
					label: 'GitHub',
					href: 'https://github.com/shore-technologies/teesta',
				},
			],
			editLink: {
				baseUrl: 'https://github.com/shore-technologies/teesta/edit/main/docs/',
			},
			customCss: ['./src/styles/custom.css'],
			expressiveCode: {
				defaultProps: { wrap: true },
			},
			// Starlight writes the title, the description, the address and the
			// card type of every page, and src/routeData.js adds the picture of
			// a shared link. These tags add the colour of the site, and icons
			// where an SVG icon is not taken.
			routeMiddleware: './src/routeData.js',
			head: [
				{ tag: 'meta', attrs: { name: 'theme-color', content: '#288C80' } },
				{ tag: 'link', attrs: { rel: 'icon', href: withBase('/favicon.ico'), sizes: '48x48' } },
				{ tag: 'link', attrs: { rel: 'apple-touch-icon', href: withBase('/apple-touch-icon.png') } },
				...(indexed ? [] : [{ tag: 'meta', attrs: { name: 'robots', content: 'noindex' } }]),
			],
			components: {
				Hero: './src/components/Hero.astro',
				SiteTitle: './src/components/SiteTitle.astro',
				// The version status: a circle and the version in the header of
				// every page, and one line at the top of the landing page.
				Header: './src/components/Header.astro',
				Banner: './src/components/StatusNotice.astro',
			},
			// The links are written from the root of the site and validated in
			// the build for the root; the copy of a version has the same pages.
			plugins: base === '/' ? [starlightLinksValidator()] : [],
			sidebar: [
				{
					label: 'Start',
					items: ['quick-start', 'install', 'validation'],
				},
				{
					label: 'Build',
					items: [
						{ label: 'Overview', slug: 'build' },
						{ label: 'GitHub Actions', slug: 'build/github-actions' },
						{ label: 'Customizing', slug: 'build/customizing' },
						{ label: 'Ejecting', slug: 'build/ejecting' },
					],
				},
				{
					label: 'Sign',
					items: [
						{ label: 'Overview', slug: 'sign' },
						{ label: 'Identity', slug: 'sign/identity' },
						{ label: 'Sigstore', slug: 'sign/sigstore' },
						{ label: 'Algorithms', slug: 'sign/algorithms' },
					],
				},
				{
					label: 'Verify',
					items: [
						{ label: 'Overview', slug: 'verify' },
						{ label: 'Build', slug: 'verify/build' },
						{ label: 'Payload', slug: 'verify/payload' },
					],
				},
				{
					label: 'Targets',
					items: [
						{ label: 'Overview', slug: 'targets' },
						'targets/sev-snp',
						'targets/tdx',
						'targets/nitro',
						'targets/cca',
						'targets/trusty',
						'targets/cvm',
						'targets/optee',
						'targets/emulators',
					],
				},
				{
					label: 'Reference',
					items: [
						{ label: 'Overview', slug: 'reference' },
						{ label: 'Manpage', slug: 'reference/cli' },
						{ label: 'Artifacts', slug: 'reference/artifacts' },
						{ label: 'Target', slug: 'reference/target' },
						{ label: 'Extension', slug: 'reference/extension' },
					],
				},
				{
					label: 'Project',
					items: [
						{ label: 'About', slug: 'project' },
						{ label: 'Roadmap', slug: 'project/roadmap' },
						{ label: 'Security Policy', slug: 'project/security' },
						{ label: 'Legal', slug: 'project/legal' },
					],
				},
			],
		}),
	],
});
