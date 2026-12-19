import { defineConfig } from "vitest/config";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";

export default defineConfig(async () => {
  const migrations = await readD1Migrations("./migrations");
  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./test/wrangler.toml" },
        miniflare: { bindings: { TEST_MIGRATIONS: migrations, MAILER: "memory", ALLOWED_EMAILS: "*" } },
      }),
    ],
    test: { setupFiles: ["./test/setup.ts"] },
  };
});
