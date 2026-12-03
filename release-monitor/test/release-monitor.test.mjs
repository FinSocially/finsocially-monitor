// node --test webplatform/tools/release-monitor/test/  (Node 20+, no packages)
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { generateKeyPairSync } from 'node:crypto'
import { brotliCompressSync, constants as zlibConstants, gzipSync } from 'node:zlib'
import {
  canonical, codeOf, keyId, outsideHostsOf, parseManifest, sha256Hex, signV1, unwrapIndex, verifyV1,
} from '../lib/release.mjs'
import { checkSite } from '../lib/site.mjs'
import { diffRecords, recordKey } from '../lib/accounts.mjs'
import { buildReport, crashResult, findingsKey } from '../lib/notify.mjs'

// The same vector as react/web/scripts/releaseFiles.test.ts and HttpApi.Host.Tests LaunchL4ReleaseFilesTests.
const VECTOR_TEXT =
  '{"format":"fs-release-files/v1","release":"v2026.11.23.1","files":['
  + '{"path":"assets/a.js","sha256":"ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb","size":1},'
  + '{"path":"index.html","sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","size":3}]}\n'

const pair = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  return { key: privateKey.export({ type: 'pkcs8', format: 'pem' }), pub: publicKey.export({ type: 'spki', format: 'pem' }) }
}

test('the canonical list is the platform\'s, byte for byte', () => {
  const text = canonical('v2026.11.23.1', [
    { path: 'index.html', sha256: sha256Hex('abc'), size: 3 },
    { path: 'assets/a.js', sha256: sha256Hex('a'), size: 1 },
  ])
  assert.equal(text, VECTOR_TEXT)
  const parsed = parseManifest(Buffer.from(VECTOR_TEXT))
  assert.equal(parsed.release, 'v2026.11.23.1')
  assert.equal(parsed.fingerprint, sha256Hex(VECTOR_TEXT))
  assert.equal(parsed.fingerprint, '4f51c1bc8583c04333d1b138152eb2947426c521753f4f997a1a9633981f76fd')
  // Any other spelling of the same facts is refused (spaces, order, no line end).
  assert.throws(() => parseManifest(Buffer.from(VECTOR_TEXT.trimEnd())))
  assert.throws(() => parseManifest(Buffer.from(VECTOR_TEXT.replace('"files":[', '"files": ['))))
  assert.throws(() => parseManifest(Buffer.from('{"format":"other"}')))
})

test('signatures are the platform\'s v1 form and only the pinned key\'s count', () => {
  const owner = pair()
  const other = pair()
  const signature = signV1(VECTOR_TEXT, owner.key)
  assert.match(signature, /^v1\.[0-9a-f]{16}\./)
  assert.equal(signature.split('.')[1], keyId(owner.pub))
  assert.equal(verifyV1(VECTOR_TEXT, signature, owner.pub), true)
  assert.equal(verifyV1(VECTOR_TEXT + ' ', signature, owner.pub), false)
  assert.equal(verifyV1(VECTOR_TEXT, signature, other.pub), false)
  assert.equal(verifyV1(VECTOR_TEXT, 'v1.0000000000000000.AAAA', owner.pub), false)
})

test('the served document is the file plus exactly the gateway\'s nonce element', () => {
  const file = '<!doctype html><html><head><title>x</title><script type="module" src="/assets/index-1.js"></script></head></html>'
  const served = file.replace('<head>', '<head><meta name="csp-nonce" content="AAAAAAAAAAAAAAAAAAAAAA==">')
  const back = unwrapIndex(Buffer.from(served))
  assert.equal(back.ok, true)
  assert.equal(back.body.toString(), file)
  assert.equal(unwrapIndex(Buffer.from(file)).ok, false)
  // A public page's own head (title, JSON-LD data) is not code; an added script is.
  const page = served.replace('</head>', '<script type="application/ld+json">{"a":1}</script></head>')
  assert.deepEqual(codeOf(Buffer.from(page)), codeOf(Buffer.from(file)))
  const injected = served.replace('</head>', '<script src="https://evil.example/x.js"></script></head>')
  assert.notDeepEqual(codeOf(Buffer.from(injected)), codeOf(Buffer.from(file)))
})

test('the browser rules\' outside hosts are read from the policy', () => {
  const policy = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' https://api.example.com wss://api.example.com https://rpc.walletconnect.org; img-src 'self' https://img.example"
  assert.deepEqual(outsideHostsOf(policy), ['https://api.example.com', 'https://rpc.walletconnect.org', 'wss://api.example.com'])
})

test('DNS changes are listed once each way', () => {
  const a = { type: 'A', name: 'Example.com', content: '1.2.3.4', ttl: 1, proxied: true }
  const before = [recordKey(a)]
  const after = [recordKey({ ...a, content: '5.6.7.8' })]
  const items = diffRecords(before, after)
  assert.equal(items.length, 2)
  assert.deepEqual(diffRecords(before, before), [])
})

test('the same findings give the same key; the report has the platform\'s fields', () => {
  const r = { ok: false, summary: '1 difference from release v1', items: [{ what: 'a.js', detail: 'x' }] }
  assert.equal(findingsKey(r), findingsKey({ ...r }))
  assert.equal(findingsKey({ ok: true, summary: 'fine', items: [] }), 'ok')
  const report = JSON.parse(buildReport('site', 'Frankfurt', { ...r, release: 'v1', fingerprint: 'a'.repeat(64) }, new Date('2026-11-23T10:00:00Z')))
  assert.deepEqual(Object.keys(report), ['format', 'kind', 'place', 'at', 'ok', 'release', 'fingerprint', 'summary', 'items'])
  assert.equal(report.format, 'fs-outside-report/v1')
})

/** A small site the way the gateway serves it: the nonce element in the document, enforced browser rules. */
async function withSite(files, { tamper, policy, status, failFirst, recompress } = {}, work) {
  const index = files['index.html']
  const failed = new Set()
  const server = createServer((req, res) => {
    const path = decodeURIComponent(new URL(req.url, 'http://x').pathname)
    const nonce = '<meta name="csp-nonce" content="BBBBBBBBBBBBBBBBBBBBBB==">'
    // LAUNCH R1 L-3: a fixed answer for a path (a CDN error, a challenge), or one failed answer before the real one
    if (status?.[path]) {
      res.statusCode = status[path]
      res.end()
      return
    }
    if (failFirst?.includes(path) && !failed.has(path)) {
      failed.add(path)
      res.statusCode = 503
      res.end()
      return
    }
    if (path === '/' || path === '/index.html' || path === '/call/new' || path === '/release-fingerprints') {
      res.setHeader('content-security-policy', policy ?? "default-src 'self'; connect-src 'self'")
      res.end(index.replace('<head>', `<head>${nonce}`))
      return
    }
    const name = path.slice(1)
    // SMALLREL1: like the gateway (SpaStaticFiles) - a copy is never a URL of its own; the copy the browser accepts is
    // sent for the file with its Content-Encoding (`recompress`: a CDN that compresses again on its own).
    if (/\.(br|gz)$/.test(name)) {
      res.statusCode = 404
      res.end()
      return
    }
    const accepted = String(req.headers['accept-encoding'] ?? '').split(',').map((s) => s.trim())
    for (const [suffix, encoding] of [['.br', 'br'], ['.gz', 'gzip']]) {
      if (accepted.includes(encoding) && `${name}${suffix}` in files) {
        res.setHeader('content-encoding', encoding)
        const again = encoding === 'br'
          ? brotliCompressSync(files[name], { params: { [zlibConstants.BROTLI_PARAM_QUALITY]: 1 } })
          : gzipSync(files[name], { level: 1 })
        res.end(recompress?.[name] ? again : (tamper?.[`${name}${suffix}`] ?? files[`${name}${suffix}`]))
        return
      }
    }
    if (name in files) {
      res.end(tamper?.[name] ?? files[name])
      return
    }
    res.statusCode = 404
    res.end()
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  try {
    return await work(`http://127.0.0.1:${server.address().port}`)
  } finally {
    server.close()
  }
}

test('the site check finds a match, a changed file, a loosened policy and a wrong signature', async () => {
  const owner = pair()
  const index = '<!doctype html><html><head><script type="module" src="/assets/a.js"></script></head><body></body></html>'
  const list = canonical('v2026.11.23.1', [
    { path: 'index.html', sha256: sha256Hex(index), size: Buffer.byteLength(index) },
    { path: 'assets/a.js', sha256: sha256Hex('console.log(1)'), size: 14 },
  ])
  const files = { 'index.html': index, 'assets/a.js': 'console.log(1)', 'release-files.json': list, 'release-files.json.sig': signV1(list, owner.key) }

  const clean = await withSite(files, {}, (site) => checkSite({ site }, owner.pub))
  assert.equal(clean.ok, true, JSON.stringify(clean.items))
  assert.equal(clean.release, 'v2026.11.23.1')
  assert.equal(clean.fingerprint, sha256Hex(list))

  const changed = await withSite(files, { tamper: { 'assets/a.js': 'console.log(2)' } }, (site) => checkSite({ site }, owner.pub))
  assert.equal(changed.ok, false)
  assert.ok(changed.items.some((i) => i.what === 'assets/a.js'))

  const loose = await withSite(files, { policy: "default-src 'self'; connect-src 'self' https://collector.example" },
    (site) => checkSite({ site }, owner.pub))
  assert.ok(loose.items.some((i) => i.detail.includes('https://collector.example')))

  const stranger = pair()
  const unsigned = await withSite(files, {}, (site) => checkSite({ site }, stranger.pub))
  assert.ok(unsigned.items.some((i) => i.what === 'release-files.json'))
})

// ---- LAUNCH R1 L-3: "could not check" is not "differs" ---------------------------------------------------------------

function signedSite() {
  const owner = pair()
  const index = '<!doctype html><html><head><script type="module" src="/assets/a.js"></script></head><body></body></html>'
  const list = canonical('v2026.11.23.1', [
    { path: 'index.html', sha256: sha256Hex(index), size: Buffer.byteLength(index) },
    { path: 'assets/a.js', sha256: sha256Hex('console.log(1)'), size: 14 },
  ])
  const files = { 'index.html': index, 'assets/a.js': 'console.log(1)', 'release-files.json': list, 'release-files.json.sig': signV1(list, owner.key) }
  return { owner, list, files }
}

/** A public list on GitHub: the fingerprints it names, or an error status. */
async function withList(fingerprints, statusCode, work) {
  const server = createServer((req, res) => {
    if (statusCode) {
      res.statusCode = statusCode
      res.end()
      return
    }
    res.setHeader('content-type', 'application/json')
    res.end(JSON.stringify({ releases: fingerprints.map((fingerprint) => ({ fingerprint })) }))
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  try {
    return await work(`http://127.0.0.1:${server.address().port}/list.json`)
  } finally {
    server.close()
  }
}

test('a file the site does not serve (an error answer, twice) is "not checked", not a difference', async () => {
  const { owner, files } = signedSite()
  const result = await withSite(files, { status: { '/assets/a.js': 503 } },
    (site) => checkSite({ site }, owner.pub, { retryDelayMs: 0 }))
  assert.equal(result.ok, true, JSON.stringify(result.items))
  assert.equal(result.incomplete, true)
  assert.ok(result.items.some((i) => i.what === 'assets/a.js' && i.detail.startsWith('not checked: answered 503')))
  assert.match(result.summary, /^Could not check everything/)
})

test('one failed answer is tried again: a file that answers the second time is checked', async () => {
  const { owner, files } = signedSite()
  const result = await withSite(files, { failFirst: ['/assets/a.js', '/release-files.json', '/call/new'] },
    (site) => checkSite({ site }, owner.pub, { retryDelayMs: 0 }))
  assert.equal(result.ok, true, JSON.stringify(result.items))
  assert.equal(result.incomplete, false, JSON.stringify(result.items))
})

test('a page or the file list that cannot be read is "not checked"; a missing signature is a difference', async () => {
  const { owner, files } = signedSite()
  const page = await withSite(files, { status: { '/call/new': 429 } }, (site) => checkSite({ site }, owner.pub, { retryDelayMs: 0 }))
  assert.equal(page.ok, true)
  assert.equal(page.incomplete, true)

  const noList = await withSite(files, { status: { '/release-files.json': 403 } }, (site) => checkSite({ site }, owner.pub, { retryDelayMs: 0 }))
  assert.equal(noList.ok, true)
  assert.equal(noList.incomplete, true)

  const noSignature = await withSite(files, { status: { '/release-files.json.sig': 404 } },
    (site) => checkSite({ site }, owner.pub, { retryDelayMs: 0 }))
  assert.equal(noSignature.ok, false)
  assert.ok(noSignature.items.some((i) => i.detail === 'the file list has no signature'))

  // A changed file is still a difference when other files could not be read.
  const both = await withSite(files, { tamper: { 'assets/a.js': 'console.log(2)' }, status: { '/call/new': 500 } },
    (site) => checkSite({ site }, owner.pub, { retryDelayMs: 0 }))
  assert.equal(both.ok, false)
  assert.equal(both.incomplete, true)
})

test('a precompressed copy is checked as the browser receives it, never as a URL of its own (SMALLREL1)', async () => {
  const owner = pair()
  const index = '<!doctype html><html><head><script type="module" src="/assets/a.js"></script></head><body></body></html>'
  const script = `console.log("${'x'.repeat(2000)}")`
  const br = brotliCompressSync(script)
  const gz = gzipSync(script, { level: 9 })
  const entry = (path, bytes) => ({ path, sha256: sha256Hex(bytes), size: Buffer.byteLength(bytes) })
  const list = canonical('v2026.12.01.2', [
    entry('index.html', index), entry('assets/a.js', script), entry('assets/a.js.br', br), entry('assets/a.js.gz', gz),
  ])
  const files = {
    'index.html': index, 'assets/a.js': script, 'assets/a.js.br': br, 'assets/a.js.gz': gz,
    'release-files.json': list, 'release-files.json.sig': signV1(list, owner.key),
  }

  const clean = await withSite(files, {}, (site) => checkSite({ site }, owner.pub, { retryDelayMs: 0 }))
  assert.equal(clean.ok, true, JSON.stringify(clean.items))
  assert.equal(clean.incomplete, false, JSON.stringify(clean.items))
  assert.equal(clean.files, 4)

  // the brotli copy changed: what a browser decodes is not the release's file
  const changed = await withSite(files, { tamper: { 'assets/a.js.br': brotliCompressSync('console.log(2)') } },
    (site) => checkSite({ site }, owner.pub, { retryDelayMs: 0 }))
  assert.equal(changed.ok, false)
  assert.ok(changed.items.some((i) => i.what === 'assets/a.js.br' && /decodes to/.test(i.detail)), JSON.stringify(changed.items))

  // a CDN that compressed again: other bytes, the same file after decoding - no difference
  const cdn = await withSite(files, { recompress: { 'assets/a.js': true } }, (site) => checkSite({ site }, owner.pub, { retryDelayMs: 0 }))
  assert.equal(cdn.ok, true, JSON.stringify(cdn.items))

  // the site has no copy to send (uncompressed answer): not checked, not a difference
  const { 'assets/a.js.gz': _gone, ...withoutGzip } = files
  const missing = await withSite(withoutGzip, {}, (site) => checkSite({ site }, owner.pub, { retryDelayMs: 0 }))
  assert.equal(missing.ok, true, JSON.stringify(missing.items))
  assert.equal(missing.incomplete, true)
  assert.ok(missing.items.some((i) => i.what === 'assets/a.js.gz' && /uncompressed/.test(i.detail)), JSON.stringify(missing.items))
})

test('the public list: unreadable is "not checked"; a new release has the hour of grace the server has', async () => {
  const { owner, list, files } = signedSite()
  const fingerprint = sha256Hex(list)
  const unreadable = await withList([], 500, (url) => withSite(files, {},
    (site) => checkSite({ site, publicListUrl: url }, owner.pub, { retryDelayMs: 0 })))
  assert.equal(unreadable.ok, true)
  assert.equal(unreadable.incomplete, true)

  const state = {}
  const now = Date.parse('2026-11-23T10:00:00Z')
  const first = await withList([], 0, (url) => withSite(files, {},
    (site) => checkSite({ site, publicListUrl: url }, owner.pub, { retryDelayMs: 0, state, now })))
  assert.equal(first.ok, true, 'a release first seen now is not a difference yet')
  assert.equal(state.firstSeen[fingerprint], now)

  const later = await withList([], 0, (url) => withSite(files, {},
    (site) => checkSite({ site, publicListUrl: url }, owner.pub, { retryDelayMs: 0, state, now: now + 61 * 60_000 })))
  assert.equal(later.ok, false, 'not on the list an hour later')
  assert.ok(later.items.some((i) => i.what === 'release'))

  const listed = await withList([fingerprint], 0, (url) => withSite(files, {},
    (site) => checkSite({ site, publicListUrl: url }, owner.pub, { retryDelayMs: 0, state, now: now + 61 * 60_000 })))
  assert.equal(listed.ok, true)
})

test('an incomplete run is reported as ok + incomplete and alerted once', () => {
  const r = { ok: true, incomplete: true, summary: 'Could not check everything', items: [{ what: 'a.js', detail: 'not checked: answered 503' }] }
  assert.notEqual(findingsKey(r), 'ok')
  assert.equal(findingsKey(r), findingsKey({ ...r }))
  const report = JSON.parse(buildReport('site', 'Frankfurt', r, new Date('2026-11-23T10:00:00Z')))
  assert.equal(report.ok, true)
  assert.equal(report.incomplete, true)
  const plain = JSON.parse(buildReport('site', 'Frankfurt', { ok: true, summary: 'fine', items: [] }, new Date('2026-11-23T10:00:00Z')))
  assert.equal('incomplete' in plain, false)
})

test('a check that crashes is reported as could-not-check, never as a difference (LAUNCH R2-7)', () => {
  const r = crashResult('site', new Error('getaddrinfo ENOTFOUND'))
  assert.equal(r.ok, true)
  assert.equal(r.incomplete, true)
  assert.match(r.summary, /the site check could not run: getaddrinfo ENOTFOUND/)
  assert.notEqual(findingsKey(r), 'ok')
  const report = JSON.parse(buildReport('site', 'Frankfurt', r, new Date('2026-11-23T10:00:00Z')))
  assert.equal(report.ok, true)
  assert.equal(report.incomplete, true)
})
