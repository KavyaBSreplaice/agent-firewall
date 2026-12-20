// Reference policy. The Rattle version in ../rattle implements and proves the
// same two rules (write containment, secret reads). Keep the two in sync.
'use strict';
const path = require('path');
const os = require('os');
const fs = require('fs');
const rattle = require('./rattle');

// Lexical normalisation: absolute, no ".", no "..", no trailing slash.
function normalize(p, cwd) {
  if (p === '~') p = os.homedir();
  else if (p.startsWith('~/')) p = path.join(os.homedir(), p.slice(2));
  else if (p.startsWith('~')) return null; // ~otheruser: refuse to guess
  return path.resolve(cwd, p);
}

// Resolve symlinks on the longest existing prefix, so a link inside the
// project that points outside it is judged by where it really goes.
function realish(abs) {
  let cur = abs, rest = [];
  while (true) {
    try { return path.join(fs.realpathSync(cur), ...rest); }
    catch { const parent = path.dirname(cur); if (parent === cur) return abs; rest.unshift(path.basename(cur)); cur = parent; }
  }
}

function inside(child, root) {
  return child === root || child.startsWith(root.endsWith('/') ? root : root + '/');
}

const SECRET_DIRS = ['.ssh', '.aws', '.gnupg', '.kube', '.docker', '.config/gcloud', '.azure'];
const SECRET_FILES = /^(\.env(\..*)?|\.netrc|\.npmrc|\.pypirc|credentials(\.json)?|id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|.*\.(pem|key|p12|pfx|keystore))$/i;

function isSecret(abs) {
  const parts = abs.split('/');
  if (SECRET_FILES.test(parts[parts.length - 1])) {
    // allow harmless templates
    if (/^\.env\.(example|sample|template)$/i.test(parts[parts.length - 1])) return false;
    return true;
  }
  const joined = '/' + parts.filter(Boolean).join('/') + '/';
  return SECRET_DIRS.some(d => joined.includes('/' + d + '/'));
}

// The raw absolute path, NOT normalised: the Rattle core does its own
// (proven) normalisation of ".", ".." and "//".
function rawAbs(p, cwd) {
  if (p === '~' || p.startsWith('~/')) return os.homedir() + p.slice(1);
  return p.startsWith('/') ? p : cwd + '/' + p;
}

// Ask the proven Rattle core. Returns a reason string, or null.
function rattleSays(op, root, p, cwd, label) {
  if (!rattle.available()) {
    return process.env.AFW_REQUIRE_RATTLE === '1' ? 'Rattle core not installed (AFW_REQUIRE_RATTLE=1)' : null;
  }
  const raw = rawAbs(p, cwd);
  const real = realish(normalize(p, cwd) || raw);
  for (const [r, q] of [[root, raw], [realish(root), real]]) {
    const v = rattle.ask(op, r, q);
    if (v === 'deny') return `${label} [proven Rattle core]`;
    if (v === 'error') return `Rattle core failed to answer, blocking to be safe`;
  }
  return null;
}

function checkWrite(p, cwd, root) {
  const n = normalize(p, cwd);
  if (n === null) return `cannot resolve path "${p}"`;
  const viaRattle = rattleSays('W', root, p, cwd, `write/delete outside project or to a secret: ${p}`);
  if (viaRattle) return viaRattle;
  const r = realish(n);
  if (!inside(n, root) || !inside(r, realish(root))) return `write/delete outside project: ${p}`;
  if (isSecret(r)) return `write to secret file: ${p}`;
  return null;
}

function checkRead(p, cwd) {
  const n = normalize(p, cwd);
  if (n === null) return `cannot resolve path "${p}"`;
  const viaRattle = rattleSays('R', '/', p, cwd, `read of secret file: ${p}`);
  if (viaRattle) return viaRattle;
  if (isSecret(n) || isSecret(realish(n))) return `read of secret file: ${p}`;
  return null;
}

function checkHost(url, allow) {
  let host;
  try { host = new URL(/^[a-z]+:\/\//i.test(url) ? url : 'https://' + url).hostname.toLowerCase(); }
  catch { return `unparseable URL: ${url}`; }
  if (allow.some(a => host === a || host.endsWith('.' + a))) return null;
  return `network access to unlisted host: ${host}`;
}

module.exports = { normalize, isSecret, inside, checkWrite, checkRead, checkHost };
