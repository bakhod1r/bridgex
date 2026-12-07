const { test, expect, signInReady } = require('../support/test');

test.beforeEach(async ({ page }) => {
  await signInReady(page, 'super', process.env.DEMO_SUPER_PASSWORD);
  await page.goto('/admin/#/tunnels');
  await expect(page.getByRole('row').filter({ hasText: 'second.localhost' })).toBeVisible();
});

test('pause and resume a tunnel through dialogs', async ({ page, request }) => {
  const row = page.getByRole('row').filter({ hasText: 'second.localhost' });
  await row.getByRole('button', { name: 'Pause second.localhost' }).click();
  const dlg = page.getByRole('dialog', { name: 'Pause tunnel' });
  await expect(dlg).toBeVisible();
  await dlg.getByRole('button', { name: '5 minutes', exact: true }).click();
  await dlg.getByRole('button', { name: 'Pause tunnel' }).click();
  await expect(dlg).toHaveCount(0);
  await expect(row.getByText(/paused until/)).toBeVisible();
  await expect.poll(async () => (await request.get(process.env.DEMO_TUNNEL_BASE.replace('demo.', 'second.') + '/ok')).status()).toBe(503);

  await row.getByRole('button', { name: 'Resume second.localhost' }).click();
  await expect(row.getByText('live', { exact: true })).toBeVisible();
  await expect.poll(async () => (await request.get(process.env.DEMO_TUNNEL_BASE.replace('demo.', 'second.') + '/ok')).status()).toBe(200);
});

test('cancel leaves the tunnel alone; kick closes it with a reason', async ({ page }) => {
  const row = page.getByRole('row').filter({ hasText: 'second.localhost' });
  await row.getByRole('button', { name: 'Kick second.localhost' }).click();
  const dlg = page.getByRole('dialog', { name: 'Kick tunnel' });
  await dlg.getByRole('button', { name: 'Cancel' }).click();
  await expect(dlg).toHaveCount(0);
  await expect(row).toBeVisible();

  await row.getByRole('button', { name: 'Kick second.localhost' }).click();
  await dlg.getByLabel('Reason shown to the client (optional)').fill('e2e kick');
  await dlg.getByRole('button', { name: 'Kick tunnel' }).click();
  await expect(page.getByText('Kicked second.localhost')).toBeVisible();
  await expect(dlg).toHaveCount(0);
});

test('keyboard only: dialog traps focus, Escape closes, focus returns to the opener', async ({ page }) => {
  const opener = page.getByRole('button', { name: 'Kick demo.localhost' });
  await opener.focus();
  await page.keyboard.press('Enter');
  const dlg = page.getByRole('dialog', { name: 'Kick tunnel' });
  await expect(dlg).toBeVisible();
  const inside = () => page.evaluate(() => !!document.activeElement && !!document.activeElement.closest('dialog'));
  expect(await inside()).toBe(true);
  for (let i = 0; i < 8; i++) {
    await page.keyboard.press('Tab');
    expect(await inside()).toBe(true);
  }
  for (let i = 0; i < 8; i++) {
    await page.keyboard.press('Shift+Tab');
    expect(await inside()).toBe(true);
  }
  await page.keyboard.press('Escape');
  await expect(dlg).toHaveCount(0);
  await expect(opener).toBeFocused();
});
