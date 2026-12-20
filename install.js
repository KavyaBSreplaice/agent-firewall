#!/usr/bin/env node
// Adds (or removes with --uninstall) the agent-firewall PreToolUse hook in
// ~/.claude/settings.json. Makes a backup first.
'use strict';
const fs = require('fs');
const path = require('path');
const os = require('os');

const settingsPath = path.join(os.homedir(), '.claude', 'settings.json');
const hookCmd = `node "${path.join(__dirname, 'hook', 'firewall.js')}"`;
const MATCHER = 'Bash|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob|WebFetch';

let s = {};
if (fs.existsSync(settingsPath)) {
  s = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
  fs.copyFileSync(settingsPath, settingsPath + '.bak-agent-firewall');
}
s.hooks = s.hooks || {};
const pre = (s.hooks.PreToolUse || []).filter(h => !(h.hooks || []).some(x => (x.command || '').includes('agent-firewall') || (x.command || '').includes('firewall.js')));
if (!process.argv.includes('--uninstall')) pre.push({ matcher: MATCHER, hooks: [{ type: 'command', command: hookCmd }] });
s.hooks.PreToolUse = pre;
fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
fs.writeFileSync(settingsPath, JSON.stringify(s, null, 2) + '\n');
console.log(process.argv.includes('--uninstall') ? 'agent-firewall removed.' : `agent-firewall installed. Hook: ${hookCmd}\nBackup: ${settingsPath}.bak-agent-firewall`);
