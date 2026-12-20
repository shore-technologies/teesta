import { defineCollection } from 'astro:content';
import { z } from 'astro/zod';
import { docsLoader } from '@astrojs/starlight/loaders';
import { docsSchema } from '@astrojs/starlight/schema';

export const collections = {
	docs: defineCollection({
		loader: docsLoader(),
		schema: docsSchema({
			extend: z.object({
				hero: z
					.object({
						// Whether the hero shows the install command of src/data/install.ts.
						install: z.boolean().optional(),
						license: z.object({ text: z.string(), link: z.string() }).optional(),
						// What follows the hero: a narrow screen shows the hero as
						// its first screen, with an arrow that leads there.
						more: z.object({ text: z.string(), link: z.string() }).optional(),
					})
					.optional(),
			}),
		}),
	}),
};
