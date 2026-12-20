// Calls the Rattle-built, proof-checked core (agent-firewall-core).
// Linux x86_64: runs the binary directly. macOS/other: runs it in Docker.
// If the core cannot be reached, the hook falls back to the JS policy and says so
// once with AFW_REQUIRE_RATTLE=1 it blocks instead.
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const BIN = process.env.AFW_CORE || path.join(os.homedir(), '.agent-firewall', 'bin', 'agent-firewall-core-linux-x86_64');

function available() {
  return fs.existsSync(BIN);
}

function runner() {
  if (process.platform === 'linux' && process.arch === 'x64') return [BIN, []];
  return ['docker', ['run', '--rm', '-i', '--platform', 'linux/amd64', '--network', 'none',
    '-v', `${path.dirname(BIN)}:/afw:ro`, 'busybox', `/afw/${path.basename(BIN)}`]];
}

// op: 'W' or 'R'. Returns 'allow' | 'deny' | 'error'.
function ask(op, root, absPath) {
  const [cmd, args] = runner();
  const r = spawnSync(cmd, args, { input: Buffer.concat([Buffer.from(op), Buffer.from([0]), Buffer.from(root), Buffer.from([0]), Buffer.from(absPath)]), timeout: 15000 });
  if (r.status === 0) return 'allow';
  if (r.status === 1) return 'deny';
  return 'error';
}

module.exports = { available, ask, BIN };
