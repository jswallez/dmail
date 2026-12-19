import type { D1Migration } from "@cloudflare/vitest-plugin";
import type { Env as DmailEnv } from "../src/env";

declare global {
  namespace Cloudflare {
    interface Env extends DmailEnv {
      TEST_MIGRATIONS: D1Migration[];
    }
  }
}
