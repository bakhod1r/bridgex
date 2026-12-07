// Starts the demo server (or attaches to a running one) and exports its URLs and logins.
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..', '..');
const PID_FILE = path.join(os.tmpdir(), 'bridgex-e2e-demo.pid');

function readEnv(file) {
  const out = {};
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    const m = /^([A-Z_]+)=(.*)$/.exec(line);
    if (m) out[m[1]] = m[2];
  }
  return out;
}

async function waitFor(file, child, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (fs.existsSync(file) && readEnv(file).DEMO_READY === '1') return;
    if (child && child.exitCode !== null) throw new Error(`console-demo.sh exited with ${child.exitCode}`);
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('console-demo.sh did not become ready');
}

module.exports = async () => {
  let envFile = process.env.CONSOLE_DEMO_ENV_FILE;
  if (!envFile) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bridgex-e2e-'));
    envFile = path.join(dir, 'demo.env');
    const logFd = fs.openSync(path.join(dir, 'demo.log'), 'a');
    process.env.E2E_DEMO_LOG = path.join(dir, 'demo.log');
    const child = spawn('bash', [path.join(ROOT, 'scripts', 'console-demo.sh')], {
      cwd: ROOT,
      env: { ...process.env, CONSOLE_DEMO_ENV: envFile },
      stdio: ['ignore', logFd, logFd],
      detached: true,
    });
    fs.writeFileSync(PID_FILE, String(child.pid));
    child.unref();
    await waitFor(envFile, child, 600_000);
  }
  Object.assign(process.env, readEnv(envFile));
};
