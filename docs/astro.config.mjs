// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';

// https://astro.build/config
export default defineConfig({
	site: 'https://teesta.io',
	output: 'static',
	integrations: [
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
			components: {
				Hero: './src/components/Hero.astro',
				SiteTitle: './src/components/SiteTitle.astro',
			},
			plugins: [starlightLinksValidator()],
			sidebar: [
				{
					label: 'Start',
					items: ['start/installation', 'start/quick-start'],
				},
				{
					label: 'Guides',
					items: [
						'guides/cli-in-a-project',
						'guides/github-actions',
						'guides/signing-and-verification',
						'guides/runtime-attestation',
						'guides/emulation',
						'guides/private-sigstore',
						'guides/extensions',
						'guides/ejecting-the-pipeline',
					],
				},
				{
					label: 'Reference',
					items: [
						'reference/targets',
						'reference/cvm',
						'reference/attestation-overview',
						'reference/families',
						'reference/measurements',
						'reference/build-output',
						'reference/cli',
						'reference/target-contract',
					],
				},
				{
					label: 'Project',
					items: ['project/contributing', 'project/make-workflow', 'project/security'],
				},
			],
		}),
	],
});
