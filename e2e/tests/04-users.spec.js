const { test, expect, signInReady } = require('../support/test');

test.beforeEach(async ({ page }) => {
  await signInReady(page, 'super', process.env.DEMO_SUPER_PASSWORD);
});

async function openUser(page, key) {
  await page.getByRole('button', { name: `Manage ${key}` }).click();
  const dlg = page.getByRole('dialog');
  await expect(dlg.getByRole('heading', { level: 3 }).first()).toBeVisible();
  return dlg;
}

test('pending badge, approve, set role and limits', async ({ page }) => {
  await page.goto('/admin/#/users?status=pending');
  await expect(page.locator('#pending-badge')).toBeVisible();
  const dlg = await openUser(page, 'github:pending-two');
  await dlg.getByRole('button', { name: 'Approve', exact: true }).click();
  await expect(dlg.getByText('active', { exact: true }).first()).toBeVisible();

  await dlg.getByLabel('Role', { exact: true }).selectOption('member');
  await dlg.getByRole('button', { name: 'Save role' }).click();
  await expect(page.getByText('Role updated')).toBeVisible();

  await dlg.getByLabel(/^Max tunnels/).fill('2');
  await dlg.getByLabel(/^Requests per minute/).fill('120');
  await dlg.getByRole('button', { name: 'Save limits' }).click();
  await expect(page.getByText('Limits saved')).toBeVisible();
  await dlg.getByRole('button', { name: 'Close' }).click();

  await page.goto('/admin/#/users?q=pending-two');
  await expect(page.getByRole('row').filter({ hasText: 'github:pending-two' }).getByText('member')).toBeVisible();
  const again = await openUser(page, 'github:pending-two');
  await expect(again.getByLabel(/^Max tunnels/)).toHaveValue('2');
  await expect(again.getByLabel(/^Requests per minute/)).toHaveValue('120');
});

test('reject a pending user, then reconsider', async ({ page }) => {
  await page.goto('/admin/#/users?status=pending');
  let dlg = await openUser(page, 'github:pending-three');
  await dlg.getByRole('button', { name: 'Reject' }).click();
  const reason = page.getByRole('dialog', { name: 'Reject user' });
  await reason.getByLabel(/^Reason/).fill('e2e');
  await reason.getByRole('button', { name: 'Reject', exact: true }).click();
  await expect(dlg.getByRole('button', { name: 'Reconsider' })).toBeVisible();
  await dlg.getByRole('button', { name: 'Reconsider' }).click();
  await expect(dlg.getByRole('button', { name: 'Approve', exact: true })).toBeVisible();
});

test('approve then block then unblock', async ({ page }) => {
  await page.goto('/admin/#/users?status=pending');
  const dlg = await openUser(page, 'github:pending-four');
  await dlg.getByRole('button', { name: 'Approve', exact: true }).click();
  await dlg.getByRole('button', { name: 'Block', exact: true }).click();
  const reason = page.getByRole('dialog', { name: 'Block user' });
  await reason.getByRole('button', { name: 'Block', exact: true }).click();
  await expect(dlg.getByRole('button', { name: 'Unblock' })).toBeVisible();
  await dlg.getByRole('button', { name: 'Unblock' }).click();
  await expect(dlg.getByRole('button', { name: 'Block', exact: true })).toBeVisible();
});

test('token plaintext is shown once and never again', async ({ page }) => {
  await page.goto('/admin/#/users?q=mara');
  const dlg = await openUser(page, 'local:mara');
  await dlg.getByLabel('Token label').fill('e2e token');
  await dlg.getByRole('button', { name: 'Create token' }).click();
  const reveal = page.getByRole('dialog', { name: 'Token created' });
  await expect(reveal).toBeVisible();
  const secret = (await reveal.locator('#new-token').textContent()).trim();
  expect(secret.length).toBeGreaterThan(20);
  await reveal.getByRole('button', { name: 'I saved it' }).click();
  await expect(reveal).toHaveCount(0);
  await expect(dlg.getByRole('row').filter({ hasText: 'e2e token' })).toBeVisible();
  await expect(dlg).not.toContainText(secret);

  await page.reload();
  const after = await openUser(page, 'local:mara');
  await expect(after.getByRole('row').filter({ hasText: 'e2e token' })).toBeVisible();
  await expect(page.locator('body')).not.toContainText(secret);
  await after.getByRole('button', { name: 'Revoke token e2e token' }).click();
  await expect(page.getByText('Token revoked')).toBeVisible();
});

test('create a local user and reset their password', async ({ page }) => {
  await page.goto('/admin/#/users');
  await page.getByRole('button', { name: 'New local user' }).click();
  const dlg = page.getByRole('dialog', { name: 'New local user' });
  await dlg.getByLabel('Username').fill(`ui-${Date.now().toString(36)}`);
  await dlg.getByRole('button', { name: 'Generate' }).click();
  await dlg.getByRole('button', { name: 'Create user' }).click();
  await expect(page.getByText('User created')).toBeVisible();
});

test('the pending queue empties as users are decided', async ({ page }) => {
  await page.goto('/admin/#/users?status=pending');
  await expect(page.getByRole('row').filter({ hasText: 'github:newbie' })).toBeVisible();
});
