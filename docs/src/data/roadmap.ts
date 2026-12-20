// The stages of the roadmap. Roadmap.astro draws a track from them.
export interface Stage {
	title: string;
	// now: where TEESTA is. tracking: work of another project that TEESTA
	// waits for.
	state: 'now' | 'tracking';
	gate: string;
	items: string[];
}

export interface Track {
	label: string;
	stages: Stage[];
}

export const stateLabels = {
	now: 'Now',
	tracking: 'Tracking',
};

// Both tracks have the same number of stages, so that their columns line up:
// the first is TEESTA's own, the others wait for work upstream.
export const tracks = {
	signing: {
		label: 'The signing track of the TEESTA roadmap',
		stages: [
			{
				title: 'Canary',
				state: 'now',
				gate: 'Published from the main branch.',
				items: [
					"Signatures use cosign's default key, ECDSA P-256 today.",
					'P-384 signatures on request.',
					"Release files are signed on Sigstore's staging instance.",
				],
			},
			{
				title: 'P-384 Rekor',
				state: 'tracking',
				gate: "Sigstore's public Rekor log signs its checkpoints with P-384.",
				items: ['0.1.0, the first release outside canary.', "Release files are signed on Sigstore's production instance."],
			},
			{
				title: 'ML-DSA in cosign',
				state: 'tracking',
				gate: 'A cosign release signs and verifies with ML-DSA.',
				items: ['ML-DSA signatures without an experimental cosign build.'],
			},
			{
				title: 'Post-quantum Sigstore',
				state: 'tracking',
				gate: "Sigstore's public post-quantum instance is in operation.",
				items: ['1.0.0, with a P-384 signature and an ML-DSA signature side by side.', 'Verification can require either signature or both.'],
			},
		],
	},
	targets: {
		label: 'The targets and emulation track of the TEESTA roadmap',
		stages: [
			{
				title: 'Local boot',
				state: 'now',
				gate: 'In canary.',
				items: ['A qemu profile on every target.', 'One script, run-qemu.sh, boots an image under QEMU.', 'OP-TEE as the seventh target.'],
			},
			{
				title: 'Arm CCA on KVM',
				state: 'tracking',
				gate: 'QEMU and Linux merge realm support for KVM.',
				items: ['Launch parameters for hosts with RME.', 'A computed realm initial measurement.'],
			},
			{
				title: 'RISC-V CoVE',
				state: 'tracking',
				gate: 'A QEMU release with CoVE guests and KVM support in mainline Linux.',
				items: ['A target for CoVE guests is evaluated.'],
			},
			{
				title: 'IGVM',
				state: 'tracking',
				gate: 'QEMU reads IGVM files for Intel TDX as it does for AMD SEV-SNP.',
				items: ['IGVM as an output of the sev-snp and tdx targets is evaluated.'],
			},
		],
	},
} satisfies Record<string, Track>;
