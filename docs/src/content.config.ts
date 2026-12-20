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
						install: z.string().optional(),
						license: z.object({ text: z.string(), link: z.string() }).optional(),
					})
					.optional(),
			}),
		}),
	}),
};
