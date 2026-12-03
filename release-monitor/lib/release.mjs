// The release's file list, its fingerprint and its signature - the same rules as the platform's own writer and checker
// (react/web/scripts/releaseFiles.ts, HttpApi.Host ReleaseChecks/ReleaseFiles.cs). Node built-ins only.
import { createHash, createPublicKey, createPrivateKey, sign, verify } from 'node:crypto'

export const FORMAT = 'fs-release-files/v1'
const SAFE_PATH = /^[A-Za-z0-9._\-+@~/]+$/
const RELEASE_TAG = /^[A-Za-z0-9._-]{1,64}$/
const SHA256 = /^[0-9a-f]{64}$/

export function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

export function isSafePath(path) {
  return typeof path === 'string' && path.length > 0 && path.length <= 400 && SAFE_PATH.test(path)
    && !path.startsWith('/') && !path.endsWith('/')
    && path.split('/').every((p) => p.length > 0 && p !== '.' && p !== '..')
    && path !== 'release-files.json' && path !== 'release-files.json.sig'
}

const ordinal = (a, b) => (a < b ? -1 : a > b ? 1 : 0)

/** The canonical text of a list (the only spelling the platform accepts). */
export function canonical(release, files) {
  if (!RELEASE_TAG.test(release)) throw new Error(`"${release}" is not a release tag`)
  const parts = [...files].sort((a, b) => ordinal(a.path, b.path)).map((f) => {
    if (!isSafePath(f.path) || !SHA256.test(f.sha256) || !Number.isSafeInteger(f.size) || f.size < 0) {
      throw new Error(`"${f.path}" cannot be in a release file list`)
    }
    return `{"path":"${f.path}","sha256":"${f.sha256}","size":${f.size}}`
  })
  return `{"format":"${FORMAT}","release":"${release}","files":[${parts.join(',')}]}\n`
}

/** Reads a downloaded list: exactly the canonical form, or an error saying why not. */
export function parseManifest(bytes) {
  const text = Buffer.from(bytes).toString('utf8')
  let doc
  try {
    doc = JSON.parse(text)
  } catch {
    throw new Error('the release file list is not JSON')
  }
  if (!doc || doc.format !== FORMAT || typeof doc.release !== 'string' || !Array.isArray(doc.files)) {
    throw new Error('the release file list is not in the fs-release-files/v1 format')
  }
  const files = doc.files.map((f) => ({ path: f?.path, sha256: f?.sha256, size: f?.size }))
  const seen = new Set()
  for (const f of files) {
    if (seen.has(f.path)) throw new Error(`"${f.path}" is listed twice`)
    seen.add(f.path)
  }
  if (canonical(doc.release, files) !== text) throw new Error('the release file list is not in its canonical form')
  return { release: doc.release, files, fingerprint: sha256Hex(Buffer.from(bytes)) }
}

/** The platform's key id of a public key: the first 16 hex digits of SHA-256 of its SubjectPublicKeyInfo. */
export function keyId(publicKeyPem) {
  const der = createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' })
  return sha256Hex(der).slice(0, 16)
}

/** "v1.<key id>.<base64 DER ECDSA signature>" over `data` (SHA-256), as stage3/signing-keys.sh writes it. */
export function signV1(data, privateKeyPem) {
  const key = createPrivateKey(privateKeyPem)
  const pub = createPublicKey(key).export({ type: 'spki', format: 'pem' })
  const der = sign('sha256', Buffer.from(data), { key, dsaEncoding: 'der' })
  return `v1.${keyId(pub)}.${der.toString('base64')}`
}

/** True when `signature` (v1) is `publicKeyPem`'s over `data`. */
export function verifyV1(data, signature, publicKeyPem) {
  const parts = String(signature ?? '').trim().split('.')
  if (parts.length !== 3 || parts[0] !== 'v1' || parts[1] !== keyId(publicKeyPem)) return false
  try {
    return verify('sha256', Buffer.from(data), { key: createPublicKey(publicKeyPem), dsaEncoding: 'der' },
      Buffer.from(parts[2], 'base64'))
  } catch {
    return false
  }
}

/**
 * The document the gateway serves for /index.html, back to the file it was made from: the gateway puts exactly ONE
 * element first into the head of every document it serves - its style nonce, <meta name="csp-nonce" content="..."> - and,
 * only for visitors who accepted trackers (the monitor sends no cookie), a tracker nonce. Anything else that differs is a
 * difference.
 */
export function unwrapIndex(served) {
  const text = Buffer.from(served).toString('utf8')
  const nonce = /(<head(?:\s[^>]*)?>)<meta name="csp-nonce" content="[A-Za-z0-9+/=_-]{22,128}">/
  if (!nonce.test(text)) return { ok: false, body: Buffer.from(served) }
  return { ok: true, body: Buffer.from(text.replace(nonce, '$1'), 'utf8') }
}

/** The script, module and stylesheet references and inline scripts of a document (what decides which code runs). */
export function codeOf(html) {
  const text = Buffer.from(html).toString('utf8')
  const refs = []
  for (const m of text.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    // Data blocks the browser never runs (the gateway's schema.org JSON-LD on public pages) are not code.
    const type = /\btype\s*=\s*"([^"]*)"/i.exec(m[1])?.[1]?.toLowerCase()
    if (type && !['module', 'text/javascript', 'application/javascript'].includes(type)) continue
    const src = /\bsrc\s*=\s*"([^"]*)"/i.exec(m[1])
    refs.push(src ? `script:${src[1]}` : `inline:${sha256Hex(m[2])}`)
  }
  for (const m of text.matchAll(/<link\b([^>]*)>/gi)) {
    const rel = /\brel\s*=\s*"([^"]*)"/i.exec(m[1])?.[1]?.toLowerCase() ?? ''
    if (rel.includes('modulepreload') || rel.includes('stylesheet') || rel.includes('preload')) {
      refs.push(`${rel}:${/\bhref\s*=\s*"([^"]*)"/i.exec(m[1])?.[1] ?? ''}`)
    }
  }
  return refs.sort()
}

/** The outside hosts a Content-Security-Policy lets a page talk to (connect, script, frame, form targets). */
export function outsideHostsOf(policy) {
  const hosts = new Set()
  for (const directive of String(policy ?? '').split(';')) {
    const [name, ...sources] = directive.trim().split(/\s+/)
    if (!['connect-src', 'script-src', 'frame-src', 'form-action', 'default-src', 'worker-src'].includes(name)) continue
    for (const s of sources) {
      if (/^(https?|wss?):\/\//i.test(s)) hosts.add(s.toLowerCase().replace(/\/+$/, ''))
    }
  }
  return [...hosts].sort()
}
