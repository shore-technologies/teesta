// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';
import teestaHeadingAnchors from './src/integrations/heading-anchors.mjs';
import teestaSocialPreviews from './src/integrations/social-previews.mjs';

// A preview build is served from another address than teesta.io. It shows a
// work-in-progress banner on every page and asks search engines not to index it.
const site = process.env.TEESTA_DOCS_SITE || 'https://teesta.io';
const preview = process.env.TEESTA_DOCS_PREVIEW === '1';

// https://astro.build/config
export default defineConfig({
	site,
	output: 'static',
	integrations: [
		teestaHeadingAnchors(),
		teestaSocialPreviews({ enabled: preview }),
		starlight({
			title: 'TEESTA',
			description:
				'TEESTA is a Packer-based build pipeline for trusted execution environment images. The teesta CLI builds the images, records their inputs and expected measurements, and signs and verifies the output.',
			logo: {
				src: './assets/logo.svg',
			},
			favicon: '/favicon.svg',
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
				{ tag: 'link', attrs: { rel: 'icon', href: '/favicon.ico', sizes: '48x48' } },
				{ tag: 'link', attrs: { rel: 'apple-touch-icon', href: '/apple-touch-icon.png' } },
				...(preview ? [{ tag: 'meta', attrs: { name: 'robots', content: 'noindex' } }] : []),
			],
			components: {
				Hero: './src/components/Hero.astro',
				SiteTitle: './src/components/SiteTitle.astro',
				...(preview ? { Banner: './src/components/PreviewBanner.astro' } : {}),
			},
			plugins: [starlightLinksValidator()],
			sidebar: [
				{
					label: 'Start',
					items: ['install', 'validation', 'quick-start'],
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
