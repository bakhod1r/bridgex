// Stops the demo started by global-setup; the script removes its own temp directory on exit.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const PID_FILE = path.join(os.tmpdir(), 'bridgex-e2e-demo.pid');

module.exports = async () => {
  let pid;
  try { pid = Number(fs.readFileSync(PID_FILE, 'utf8')); } catch (e) { return; }
  try { process.kill(-pid, 'SIGTERM'); } catch (e) { /* already gone */ }
  // Give the script a moment to run its cleanup trap.
  const end = Date.now() + 10_000;
  while (Date.now() < end) {
    try { process.kill(pid, 0); } catch (e) { break; }
    await new Promise((r) => setTimeout(r, 100));
  }
  try { fs.unlinkSync(PID_FILE); } catch (e) { /* ignore */ }
};
