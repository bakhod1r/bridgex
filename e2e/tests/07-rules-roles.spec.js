const { test, expect, signInReady } = require('../support/test');

test.beforeEach(async ({ page }) => {
  await signInReady(page, 'super', process.env.DEMO_SUPER_PASSWORD);
});

test('abuse rules: shipped rules are disabled, create, enable, edit and delete a rule', async ({ page, problems }) => {
  problems.allow(/admin\/api\/rules\//); // the invalid edit below is refused with 400 on purpose
  await page.goto('/admin/#/setup');
  const card = page.locator('section.card').filter({ has: page.getByRole('heading', { name: 'Abuse rules' }) });
  await expect(card.getByRole('row').filter({ hasText: 'high-request-rate' })).toBeVisible();
  await expect(card.getByRole('button', { name: 'Enable rule high-request-rate' })).toBeVisible();

  await card.getByRole('button', { name: 'New rule' }).click();
  const dlg = page.getByRole('dialog');
  await dlg.getByLabel('Name', { exact: true }).fill('e2e-rule');
  await dlg.getByLabel('Threshold').fill('1000');
  await dlg.getByRole('button', { name: 'Create rule' }).click();
  await expect(page.getByText('Rule created')).toBeVisible();
  const row = card.getByRole('row').filter({ hasText: 'e2e-rule' });
  await expect(row).toBeVisible();

  await row.getByRole('button', { name: 'Enable rule e2e-rule' }).click();
  await expect(page.getByText('Rule enabled')).toBeVisible();
  await expect(card.getByRole('button', { name: 'Disable rule e2e-rule' })).toBeVisible();

  await card.getByRole('button', { name: 'Edit rule e2e-rule' }).click();
  await dlg.getByLabel('Threshold').fill('1500');
  await dlg.getByRole('button', { name: 'Save rule' }).click();
  await expect(page.getByText('Rule saved')).toBeVisible();
  await expect(card.getByRole('row').filter({ hasText: 'e2e-rule' })).toContainText('1500');

  // The server refuses an invalid combination and the dialog shows why.
  await card.getByRole('button', { name: 'Edit rule e2e-rule' }).click();
  await dlg.getByLabel('Window (seconds)').fill('5');
  await dlg.getByRole('button', { name: 'Save rule' }).click();
  await expect(dlg.getByRole('alert')).toContainText('window_secs');
  await dlg.getByRole('button', { name: 'Cancel' }).click();

  await card.getByRole('button', { name: 'Delete rule e2e-rule' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Delete', exact: true }).click();
  await expect(page.getByText('Rule deleted')).toBeVisible();
  await expect(card.getByRole('row').filter({ hasText: 'e2e-rule' })).toHaveCount(0);
});

test('roles: an admin edits a role and the matrix reflects it', async ({ page }) => {
  await page.goto('/admin/#/roles');
  const box = page.getByLabel('viewer can View audit log');
  await expect(box).not.toBeChecked();
  await box.check();
  await page.getByRole('button', { name: 'Save viewer' }).click();
  await expect(page.getByText('Saved viewer permissions')).toBeVisible();
  await expect(page.getByLabel('viewer can View audit log')).toBeChecked();
  // Restore the default so other specs see the shipped matrix.
  await page.getByLabel('viewer can View audit log').uncheck();
  await page.getByRole('button', { name: 'Save viewer' }).click();
  await expect(page.getByText('Saved viewer permissions').last()).toBeVisible();
  await expect(page.getByLabel('viewer can View audit log')).not.toBeChecked();
  // `pause` and the admin column are not editable.
  await expect(page.getByLabel('member can Pause and resume tunnels')).toHaveCount(0);
  await expect(page.getByLabel('admin can View audit log')).toHaveCount(0);
});
