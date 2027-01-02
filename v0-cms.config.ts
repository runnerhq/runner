import { defineConfig, defineCollection } from "v0-cms/config";
import { z } from "zod";
export default defineConfig({
  collections: {
    pages: defineCollection({
      label: "Runner guides",
      schema: z.object({
        title: z.string().min(1),
        status: z.enum(["published", "draft"]),
      }),
    }),
  },
});
