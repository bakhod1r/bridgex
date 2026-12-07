// @ts-check
const { defineConfig, devices } = require('@playwright/test');

// The suite starts scripts/console-demo.sh itself (global-setup) unless CONSOLE_DEMO_ENV_FILE
// points at the env file of a demo that is already running.
module.exports = defineConfig({
  testDir: './tests',
  globalSetup: require.resolve('./support/global-setup.js'),
  globalTeardown: require.resolve('./support/global-teardown.js'),
  // Tests share one server and mutate its data, so they run one at a time, in file order.
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  timeout: 45_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    ...devices['Desktop Chrome'],
    headless: true,
    channel: process.env.E2E_CHANNEL || 'chromium',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    // baseURL comes from the demo env at runtime: see support/test.js.
  },
});
