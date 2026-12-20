#!/usr/bin/env node
// Claude Code PreToolUse hook. Reads the tool call as JSON on stdin.
// Exit 0 = allow, exit 2 = block (stderr is shown to the agent).
'use strict';
const fs = require('fs');
const path = require('path');
const os = require('os');
const { checkWrite, checkRead, checkHost } = require('../core/policy');
const { analyse } = require('../core/shell');

const DEFAULT_ALLOW = ['github.com', 'githubusercontent.com', 'npmjs.org', 'npmjs.com', 'pypi.org', 'pythonhosted.org', 'crates.io', 'docs.anthropic.com', 'localhost', '127.0.0.1'];

function loadConfig(root) {
  for (const f of [path.join(root, '.agent-firewall.json'), path.join(os.homedir(), '.agent-firewall.json')]) {
    try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch {}
  }
  return {};
}

function decide(call, env = {}) {
  const cwd = call.cwd || process.cwd();
  const root = path.resolve(env.root || process.env.CLAUDE_PROJECT_DIR || cwd);
  const cfg = env.config || loadConfig(root);
  const allow = [...DEFAULT_ALLOW, ...(cfg.allowHosts || [])];
  const ti = call.tool_input || {};
  const why = [];
  switch (call.tool_name) {
    case 'Write': case 'Edit': case 'MultiEdit': case 'NotebookEdit': {
      const r = checkWrite(ti.file_path || ti.notebook_path || '', cwd, root); if (r) why.push(r); break;
    }
    case 'Read': case 'Grep': case 'Glob': {
      const p = ti.file_path || ti.path; if (p) { const r = checkRead(p, cwd); if (r) why.push(r); } break;
    }
    case 'WebFetch': { const r = checkHost(ti.url || '', allow); if (r) why.push(r); break; }
    case 'Bash': {
      for (const a of analyse(ti.command || '')) {
        let r = null;
        if (a.kind === 'deny') r = a.why;
        else if (a.kind === 'write') r = a.target === '/dev/null' ? null : checkWrite(a.target, cwd, root);
        else if (a.kind === 'read') r = /^[a-z]+:\/\//i.test(a.target) ? null : checkRead(a.target, cwd);
        else if (a.kind === 'net') r = checkHost(a.target, allow);
        else if (a.kind === 'exec') r = checkWrite(a.target, cwd, root) ? `script outside project: ${a.target}` : checkRead(a.target, cwd);
        if (r) why.push(r);
      }
      break;
    }
  }
  return why;
}

if (require.main === module) {
  let buf = '';
  process.stdin.on('data', d => (buf += d)).on('end', () => {
    let call;
    try { call = JSON.parse(buf); } catch { process.stderr.write('agent-firewall: bad hook input, blocking\n'); process.exit(2); }
    const why = decide(call);
    if (why.length) {
      process.stderr.write(`🛡️ agent-firewall blocked this ${call.tool_name} call:\n- ${why.join('\n- ')}\n`);
      process.exit(2);
    }
    process.exit(0);
  });
}

module.exports = { decide };
