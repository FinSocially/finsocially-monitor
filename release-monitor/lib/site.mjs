// The site check: download the public site's files and compare every one with the release's signed file list.
import { brotliDecompressSync, gunzipSync } from 'node:zlib'
import { codeOf, outsideHostsOf, parseManifest, sha256Hex, unwrapIndex, verifyV1 } from './release.mjs'
import { getBytes, getJson, getRawBytes, mapLimited } from './http.mjs'

/** The precompressed copies the build puts beside a file (react/web/scripts/precompress.ts) and their encodings. */
const PRECOMPRESSED = [{ suffix: '.br', encoding: 'br' }, { suffix: '.gz', encoding: 'gzip' }]

/** The outside hosts the platform's browser rules name (ContentSecurityPolicies.cs, LAUNCH L4). A policy that lets the
 *  page talk to anything else is a difference. Deployment-specific hosts (the API, media, LiveKit) come from the config.
 *  LAUNCH R1 L-27: Gateway.Tests LaunchR1CspTests reads this list and the gateway's policy and fails when they differ -
 *  change both together. */
export const DEFAULT_ALLOWED_HOSTS = [
  'wss://relay.walletconnect.org', 'https://rpc.walletconnect.org', 'https://pulse.walletconnect.org',
  'https://api.web3modal.org', 'https://verify.walletconnect.com', 'https://verify.walletconnect.org',
  'https://polygon-bor-rpc.publicnode.com', 'https://www.youtube-nocookie.com', 'https://player.vimeo.com',
  'https://accounts.google.com',
  // AGENTGAPS item 4: Cloudflare Turnstile (sign-in pages and the claim wallet confirmation; script and its frame)
  'https://challenges.cloudflare.com',
]

/** LAUNCH R1 L-3: how long a release this monitor sees may be missing from the public list before that counts - the
 *  server's own check allows the same hour (ReleaseChecksService.UnlistedAfter) for the Owners to publish it. */
export const UNLISTED_GRACE_MINUTES = 60

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

/**
 * Checks `config.site` (https://app.example.com):
 *  1. /release-files.json: the canonical list; its SHA-256 is the fingerprint;
 *  2. /release-files.json.sig: signed with the release key pinned in the config (never one the site offers);
 *  3. optionally the fingerprint is on the public list (a file the Owners publish on GitHub, not on the site) - after
 *     the same hour of grace the server allows (`config.unlistedGraceMinutes`, counted from the first run that saw it);
 *  4. EVERY listed file downloaded and hashed (index.html with the gateway's one nonce element taken out);
 *  5. the app's documents (config.routes) load exactly the scripts and styles of the signed index.html;
 *  6. the documents' browser rules are enforced and name no outside host beyond the allowed ones.
 * LAUNCH R1 L-3: what DIFFERS and what could not be CHECKED are kept apart. Only a difference makes `ok` false (a listed
 * file whose bytes differ, a bad or absent signature, other code in a document, a weaker or wider browser policy, a
 * release missing from the public list after the grace); the platform pauses calls on that alone. A file or page that
 * could not be read (an answer other than 200, a time-out, a refused connection - each tried twice) or a public list
 * that could not be read makes `incomplete` true: the Owners are told, calls are not paused.
 * Answers { ok, incomplete, release, fingerprint, summary, items, files }.
 */
export async function checkSite(config, releaseKeyPem, { fetchLimit = 6, state = null, now = Date.now(), retryDelayMs = 1000 } = {}) {
  const site = String(config.site).replace(/\/+$/, '')
  const differences = []
  const missed = []
  const differ = (what, detail) => differences.push({ what, detail })
  const notChecked = (what, detail) => missed.push({ what, detail })

  // One retry for an answer that is not a 200 or a fetch that failed: a single slow or refused answer is not a finding.
  const getTwice = async (url, options, get = getBytes) => {
    let last
    for (let attempt = 0; attempt < 2; attempt++) {
      if (attempt > 0 && retryDelayMs > 0) await sleep(retryDelayMs)
      try {
        last = await get(url, options)
        if (last.status === 200) return last
      } catch (error) {
        last = { error }
      }
    }
    return last
  }
  const failure = (answer) => (answer.error ? `could not be read (${answer.error.message})` : `answered ${answer.status}`)

  const result = (release, fingerprint, files) => {
    const ok = differences.length === 0
    const incomplete = missed.length > 0
    const notCheckedText = incomplete ? `${missed.length} item${missed.length === 1 ? '' : 's'} could not be checked` : ''
    const of = release ? ` from release ${release}` : ''
    return {
      ok,
      incomplete,
      release,
      fingerprint,
      summary: !ok
        ? `${differences.length} difference${differences.length === 1 ? '' : 's'}${of}${incomplete ? `; ${notCheckedText}` : ''}`
        : incomplete
          ? `Could not check everything${release ? ` of release ${release}` : ''}: ${notCheckedText} (nothing found that differs)`
          : `Every file matches release ${release} (${files} files)`,
      items: [...differences, ...missed.map((m) => ({ what: m.what, detail: `not checked: ${m.detail}` }))].slice(0, 20),
      files,
    }
  }

  const listed = await getTwice(`${site}/release-files.json`)
  if (listed.status !== 200) {
    notChecked('release-files.json', failure(listed))
    return result(null, null, 0)
  }
  let manifest
  try {
    manifest = parseManifest(listed.body)
  } catch (error) {
    differ('release-files.json', String(error.message))
    return result(null, null, 0)
  }
  const signature = await getTwice(`${site}/release-files.json.sig`, { maxBytes: 4096 })
  if (signature.status === 200) {
    if (!verifyV1(listed.body, signature.body.toString('utf8'), releaseKeyPem)) {
      differ('release-files.json', 'the file list is not signed with the release key')
    }
  } else if (signature.status === 404 || signature.status === 410) {
    differ('release-files.json', 'the file list has no signature')
  } else {
    notChecked('release-files.json.sig', failure(signature))
  }

  if (config.publicListUrl) {
    try {
      const list = await getJson(config.publicListUrl, null, { follow: true })
      const known = new Set((list?.releases ?? []).map((r) => r?.fingerprint))
      if (!known.has(manifest.fingerprint)) {
        const graceMs = (config.unlistedGraceMinutes ?? UNLISTED_GRACE_MINUTES) * 60_000
        let firstSeen = now
        if (state) {
          state.firstSeen ??= {}
          state.firstSeen[manifest.fingerprint] ??= now
          firstSeen = state.firstSeen[manifest.fingerprint]
          for (const [fp, at] of Object.entries(state.firstSeen)) {
            if (now - at > 30 * 24 * 3600_000) delete state.firstSeen[fp]
          }
        }
        if (now - firstSeen >= graceMs) differ('release', `release ${manifest.release} is not on the public list`)
      }
    } catch (error) {
      notChecked('public list', `could not be read (${error.message})`)
    }
  }

  let indexBody = null
  const maxBytes = config.maxFileBytes ?? 64 * 1024 * 1024
  // SMALLREL1 (1 Dec): a precompressed copy (`x.js.br`, `x.js.gz`) of a listed file is never a URL of its own - the
  // gateway refuses it (404) and sends its bytes for `x.js` to a browser that accepts the encoding. So the copy is
  // checked the way a browser receives it: `x.js` asked with only that encoding accepted, the bytes read as sent (not
  // decompressed by the client) and compared with the copy - or, when a CDN compressed again on its own, decoded and
  // compared with the release's `x.js`. The file itself is asked with no encoding (`identity`): both are checked.
  const byPath = new Map(manifest.files.map((f) => [f.path, f]))
  const listedPaths = new Set(byPath.keys())
  const urlOf = (path) => `${site}/${path.split('/').map(encodeURIComponent).join('/')}`
  const tooLarge = (answer, file) => answer.error && /is larger than/.test(String(answer.error.message)) && file.size <= maxBytes
  const checkCopy = async (file, copy) => {
    const original = file.path.slice(0, -copy.suffix.length)
    const served = await getTwice(urlOf(original), { maxBytes, timeoutMs: 60_000, headers: { 'accept-encoding': copy.encoding } }, getRawBytes)
    if (served.status !== 200) {
      if (tooLarge(served, file)) differ(file.path, `served larger than the release's ${file.size} bytes`)
      else notChecked(file.path, `${original} with ${copy.encoding} accepted ${failure(served)}`)
      return
    }
    const encoding = String(served.headers.get('content-encoding') ?? '').trim().toLowerCase()
    if (encoding !== copy.encoding) {
      notChecked(file.path, `${original} was sent ${encoding ? `as ${encoding}` : 'uncompressed'} to a browser that accepts only ${copy.encoding}`)
      return
    }
    if (served.body.length === file.size && sha256Hex(served.body) === file.sha256) return
    // Not the release's copy byte for byte: a CDN may compress again on its own. What counts is what the browser gets
    // after decoding - it must be the release's file itself; anything else (or bytes that do not decode) differs.
    let decoded = null
    try {
      decoded = copy.encoding === 'br' ? brotliDecompressSync(served.body, { maxOutputLength: maxBytes }) : gunzipSync(served.body, { maxOutputLength: maxBytes })
    } catch {
      decoded = null
    }
    const of = byPath.get(original)
    if (!decoded || decoded.length !== of.size || sha256Hex(decoded) !== of.sha256) {
      differ(file.path, `sent for ${original} (${copy.encoding}) ${decoded ? `decodes to ${sha256Hex(decoded).slice(0, 16)}…` : 'does not decode'}, the release has ${of.sha256.slice(0, 16)}…`)
    }
  }
  await mapLimited(manifest.files, fetchLimit, async (file) => {
    const copy = PRECOMPRESSED.find((c) => file.path.endsWith(c.suffix) && listedPaths.has(file.path.slice(0, -c.suffix.length)))
    if (copy) {
      await checkCopy(file, copy)
      return
    }
    const url = urlOf(file.path)
    const served = await getTwice(url, { maxBytes, timeoutMs: 60_000, headers: { 'accept-encoding': 'identity' } })
    if (served.status !== 200) {
      // A file larger than the limit while the release's is not: that is a difference, not a failed read.
      if (served.error && /is larger than/.test(String(served.error.message)) && file.size <= maxBytes) {
        differ(file.path, `served larger than the release's ${file.size} bytes`)
      } else {
        notChecked(file.path, failure(served))
      }
      return
    }
    let body = served.body
    if (file.path === 'index.html') {
      const unwrapped = unwrapIndex(body)
      if (!unwrapped.ok) {
        differ(file.path, 'the served document does not have the gateway\'s nonce element where it belongs')
      }
      body = unwrapped.body
      indexBody = body
    }
    if (body.length !== file.size || sha256Hex(body) !== file.sha256) {
      differ(file.path, `served ${sha256Hex(body).slice(0, 16)}…, the release has ${file.sha256.slice(0, 16)}…`)
    }
  })

  const expectedCode = indexBody ? JSON.stringify(codeOf(indexBody)) : null
  const allowed = new Set([...DEFAULT_ALLOWED_HOSTS, ...(config.allowedOutsideHosts ?? [])].map((h) => h.toLowerCase()))
  const own = new URL(site).origin
  for (const route of config.routes ?? ['/', '/release-fingerprints', '/call/new']) {
    const doc = await getTwice(`${site}${route}`, { maxBytes: 4 * 1024 * 1024 })
    if (doc.status !== 200) {
      notChecked(route, failure(doc))
      continue
    }
    if (expectedCode && JSON.stringify(codeOf(doc.body)) !== expectedCode) {
      differ(route, 'loads other scripts or styles than the signed release')
    }
    const enforced = doc.headers.get('content-security-policy')
    if (!enforced) {
      differ(route, doc.headers.get('content-security-policy-report-only')
        ? 'the browser rules are only reported, not enforced'
        : 'the document has no browser rules (Content-Security-Policy)')
    } else {
      const extra = outsideHostsOf(enforced).filter((h) => !allowed.has(h) && !h.startsWith(own) && !h.startsWith(own.replace(/^https/, 'wss')))
      if (extra.length > 0) differ(route, `the browser rules also allow ${extra.slice(0, 5).join(', ')}`)
    }
  }

  return result(manifest.release, manifest.fingerprint, manifest.files.length)
}
