// Conservative shell analyser. It does not try to understand everything:
// anything it cannot read with confidence is blocked.
'use strict';

function tokenize(cmd) {
  const segs = [[]]; let cur = null, i = 0, q = null;
  const push = () => { if (cur !== null) segs[segs.length - 1].push(cur); cur = null; };
  while (i < cmd.length) {
    const c = cmd[i];
    if (q) {
      if (c === q) q = null;
      else if (c === '\\' && q === '"' && i + 1 < cmd.length) { cur += cmd[++i]; }
      else cur += c;
      i++; continue;
    }
    if (c === "'" || c === '"') { q = c; cur = cur ?? ''; i++; continue; }
    if (c === '\\' && i + 1 < cmd.length) { cur = (cur ?? '') + cmd[i + 1]; i += 2; continue; }
    if (/\s/.test(c) && c !== '\n') { push(); i++; continue; }
    if (c === '\n' || c === ';' || c === '&' || c === '|') {
      push();
      if ((c === '&' || c === '|') && cmd[i + 1] === c) i++;
      segs.push([]); i++; continue;
    }
    if (c === '>' || c === '<') {
      if (/^\d+$/.test(cur ?? '')) cur = null; // fd number like 2>
      push();
      if (c === '<' && cmd[i + 1] === '<') throw new Error('heredocs are not supported');
      if (c === '>' && cmd[i + 1] === '&' && /\d|-/.test(cmd[i + 2] || '')) { i += 3; continue; } // 2>&1
      let op = c; if (cmd[i + 1] === '>') { op += '>'; i++; }
      segs[segs.length - 1].push({ redir: op }); i++; continue;
    }
    cur = (cur ?? '') + c; i++;
  }
  if (q) throw new Error('unbalanced quote');
  push();
  return segs.filter(s => s.length);
}

const DANGEROUS = /\$\(|`|<\(|>\(|\$\{?[A-Za-z_]/; // substitution / variables
const OPAQUE = new Set(['eval', 'sh', 'bash', 'zsh', 'source', '.', 'exec', 'xargs', 'env', 'sudo', 'su', 'doas', 'osascript', 'perl', 'ruby', 'python', 'python3', 'node', 'deno', 'php', 'awk', 'find', 'crontab', 'launchctl', 'chmod', 'chown']);
const WRITERS = new Set(['rm', 'rmdir', 'unlink', 'mv', 'cp', 'touch', 'mkdir', 'truncate', 'tee', 'ln', 'install', 'rsync', 'shred', 'dd']);
const NET = new Set(['curl', 'wget', 'http', 'nc', 'ncat', 'netcat', 'telnet', 'ssh', 'scp', 'sftp', 'ftp']);
const SAFE_INTERP = /^(python3?|node)$/; // allowed only when running a file in the project, see below

// Returns list of actions: {kind:'write'|'read'|'net'|'deny', target, why?}
function analyse(cmd) {
  if (DANGEROUS.test(cmd)) return [{ kind: 'deny', why: "$(...), backticks and variables can't be checked" }];
  let segs;
  try { segs = tokenize(cmd); } catch (e) { return [{ kind: 'deny', why: e.message }]; }
  const acts = [];
  for (const seg of segs) {
    // redirections
    for (let k = 0; k < seg.length; k++) {
      if (seg[k] && typeof seg[k] === 'object') {
        const t = seg[k + 1];
        if (typeof t !== 'string') { acts.push({ kind: 'deny', why: 'redirection without target' }); continue; }
        acts.push({ kind: seg[k].redir === '<' ? 'read' : 'write', target: t });
        seg[k + 1] = null;
      }
    }
    const words = seg.filter(w => typeof w === 'string');
    while (words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0])) words.shift(); // FOO=bar cmd
    if (!words.length) continue;
    const prog = words[0].split('/').pop();
    const args = words.slice(1);
    const pathArgs = args.filter(a => !a.startsWith('-'));
    if (prog === 'git' || prog === 'npm' || prog === 'pnpm' || prog === 'yarn' || prog === 'cargo' || prog === 'pip') {
      // package managers / git push can reach the network; allowed but reported
      for (const a of pathArgs) acts.push({ kind: 'read', target: a });
      continue;
    }
    if (SAFE_INTERP.test(prog) && pathArgs.length && !args.includes('-c') && !args.includes('-e')) {
      acts.push({ kind: 'exec', target: pathArgs[0] });
      continue;
    }
    if (OPAQUE.has(prog)) { acts.push({ kind: 'deny', why: `"${prog}" can run arbitrary code the firewall cannot check` }); continue; }
    if (WRITERS.has(prog)) {
      for (const a of pathArgs) {
        if (prog === 'dd') { const m = a.match(/^(of|if)=(.*)$/); if (m) acts.push({ kind: m[1] === 'of' ? 'write' : 'read', target: m[2] }); continue; }
        acts.push({ kind: (prog === 'cp' || prog === 'rsync' || prog === 'install') && a !== pathArgs[pathArgs.length - 1] ? 'read' : 'write', target: a });
      }
      continue;
    }
    if (NET.has(prog)) {
      const hosts = pathArgs.filter(a => !a.startsWith('@')).map(a => a.includes('@') && prog.match(/^s/) ? a.split('@').pop().split(':')[0] : a)
        .filter(a => /[.:]/.test(a) || prog !== 'curl');
      if (!hosts.length) acts.push({ kind: 'deny', why: `${prog} with no recognisable host` });
      for (const h of hosts) acts.push({ kind: 'net', target: h });
      if (args.some(a => /^-(d|F|T|-data|-upload-file|-form)/.test(a))) for (const a of args) if (a.startsWith('@')) acts.push({ kind: 'read', target: a.slice(1) });
      continue;
    }
    // any other command: every argument is treated as a possible read
    for (const a of pathArgs) acts.push({ kind: 'read', target: a });
  }
  return acts;
}

module.exports = { tokenize, analyse };
