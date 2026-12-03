import { defineConfig, devices } from "@playwright/test";

// Artifact-only review pictures, against the real service. The workflow copies
// this file and its test beside whichever public ref it was asked to picture.
export default defineConfig({
  testDir: "./tests/pictures",
  testMatch: "review.ts",
  globalSetup: "./tests/service/start-service.ts",
  timeout: 1_200_000,
  workers: 1,
  retries: 0,
  reporter: "list",
  outputDir: "./test-results/picture-review",
  projects: [{
    name: "chromium",
    use: { ...devices["Desktop Chrome"], deviceScaleFactor: 1, colorScheme: "dark" },
  }],
});
