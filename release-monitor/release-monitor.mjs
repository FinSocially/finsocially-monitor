#!/usr/bin/env node
// release-monitor - LAUNCH L4 (design C19 "Outside checks", "Check it yourself"). Runs OUTSIDE our servers (another
// cloud, a GitHub Actions schedule, a small VPS - where is the Owners' decision, Production_Runbook "Outside monitor").
// Node 20+ and its built-ins only: nothing to install, nothing that can be swapped under it.
//
//   node release-monitor.mjs verify <https://site> --key <release-signing.pub.pem> [--list <url of the public list>]
//        [--config <monitor.json>: the deployment's own other addresses, allowedOutsideHosts - monitor.finsocially.json]
//        the RELEASE CHECKER anyone can run: downloads every file of the site, checks it against the signed release
//        file list, prints the fingerprint; exit 0 = match, 1 = a difference
//   node release-monitor.mjs run --config <monitor.json> [--only site,dns,hosting,certificates]
//        the MONITOR (every 10 minutes): the checks the config switches on; a new finding is alerted to the Owners
//        directly (Telegram / ntfy / webhook), a heartbeat ping per run, and a signed copy of each result is sent to the
//        platform's page (Admin > Release checks; the public fingerprints page)
//   node release-monitor.mjs keygen --out <dir>
//        this place's report key pair (ECDSA P-256): the private key stays here, the public key goes into
//        Admin > Release checks > Settings > Outside monitor keys
import { generateKeyPairSync } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { keyId } from './lib/release.mjs'
import { checkSite } from './lib/site.mjs'
import { checkCertificates, checkDns, checkHosting } from './lib/accounts.mjs'
import { alertText, crashResult, findingsKey, heartbeat, sendAlert, sendReport } from './lib/notify.mjs'

function arg(name, fallback = null) {
  const i = process.argv.indexOf(name)
  return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback
}

function loadState(file) {
  try {
    return JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    return {}
  }
}

function saveState(file, state) {
  writeFileSync(`${file}.new`, JSON.stringify(state, null, 2))
  renameSync(`${file}.new`, file)
}

async function verify() {
  const site = process.argv[3]
  // SMALLREL1 (1 Dec): --config <monitor.json> gives the deployment's own other addresses (allowedOutsideHosts: the API,
  // the content host, LiveKit, object storage) and, when not given here, the public list - without them every one of
  // the platform's own hosts in the browser rules counted as a difference (monitor.finsocially.json).
  const configFile = arg('--config')
  const config = configFile ? JSON.parse(readFileSync(configFile, 'utf8')) : {}
  const keyFile = arg('--key')
  if (!site || site.startsWith('--') || !keyFile) {
    console.error('usage: node release-monitor.mjs verify <https://site> --key <release-signing.pub.pem> [--list <url>] [--config <monitor.json>]')
    process.exit(2)
  }
  const key = readFileSync(keyFile, 'utf8')
  console.log(`release key ${keyId(key)}`)
  // (the release checker anyone runs has no memory of earlier runs: "not on the public list" counts at once)
  const result = await checkSite({
    site,
    publicListUrl: arg('--list', config.publicListUrl ?? null),
    allowedOutsideHosts: config.allowedOutsideHosts ?? [],
    routes: ['/'],
    unlistedGraceMinutes: 0,
  }, key)
  console.log(result.summary)
  if (result.fingerprint) console.log(`fingerprint ${result.fingerprint}`)
  for (const item of result.items) console.log(`  - ${item.what}: ${item.detail}`)
  // exit 0 = match, 1 = a difference, 3 = nothing differs but not everything could be checked (LAUNCH R1 L-3)
  process.exit(!result.ok ? 1 : result.incomplete ? 3 : 0)
}

async function run() {
  const configFile = arg('--config')
  if (!configFile) {
    console.error('usage: node release-monitor.mjs run --config <monitor.json> [--only site,dns,hosting,certificates]')
    process.exit(2)
  }
  const config = JSON.parse(readFileSync(configFile, 'utf8'))
  if (!config.place) throw new Error('the config names no place (where this monitor runs, e.g. "Frankfurt")')
  const stateFile = config.stateFile ?? join(process.cwd(), `release-monitor-state-${config.place.replace(/[^A-Za-z0-9]+/g, '-')}.json`)
  const state = loadState(stateFile)
  state.findings ??= {}
  const only = (arg('--only') ?? '').split(',').filter(Boolean)
  const wanted = (kind) => (only.length === 0 || only.includes(kind))
  const checks = []
  if (config.site && wanted('site')) {
    checks.push(['site', () => checkSite(config, readFileSync(config.releaseKeyFile, 'utf8'), { state })])
  }
  if (config.dns && wanted('dns')) checks.push(['dns', () => checkDns(config, state)])
  if ((config.cloudflare || config.hetzner) && wanted('hosting')) checks.push(['hosting', () => checkHosting(config, state)])
  if (config.certificates && wanted('certificates')) checks.push(['certificates', () => checkCertificates(config, state)])

  let allOk = true
  for (const [kind, check] of checks) {
    let result
    try {
      result = await check()
    } catch (error) {
      result = crashResult(kind, error)
    }
    // LAUNCH R1 L-3: "could not check" is not a difference (the platform does not pause calls for it), but the Owners are
    // told like for a finding (the alert below, and the heartbeat's "fail")
    allOk &&= result.ok && !result.incomplete
    console.log(`${kind}: ${!result.ok ? 'FOUND SOMETHING' : result.incomplete ? 'COULD NOT CHECK EVERYTHING' : 'ok'} - ${result.summary}`)
    const key = findingsKey(result)
    if (state.findings[kind] !== key) {
      // A new finding (or back to normal after one): the Owners are told directly.
      if (key !== 'ok' || (state.findings[kind] && state.findings[kind] !== 'ok')) {
        const sent = await sendAlert(config, alertText(kind, config.place, result)).catch((e) => {
          console.error(`alert could not be sent: ${e.message}`)
          return []
        })
        console.log(`  alerted: ${sent.join(', ') || 'no alert channel configured'}`)
      }
      state.findings[kind] = key
    }
    await sendReport(config, kind, result).catch((e) => console.error(`  report: ${e.message}`))
  }
  saveState(stateFile, state)
  await heartbeat(config, allOk).catch((e) => console.error(`heartbeat: ${e.message}`))
  process.exit(allOk ? 0 : 1)
}

function keygen() {
  const out = arg('--out')
  if (!out) {
    console.error('usage: node release-monitor.mjs keygen --out <dir>')
    process.exit(2)
  }
  mkdirSync(out, { recursive: true })
  const keyFile = join(out, 'release-monitor.key.pem')
  if (existsSync(keyFile)) throw new Error(`${keyFile} exists - move it aside first`)
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  writeFileSync(keyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
  const pub = publicKey.export({ type: 'spki', format: 'pem' })
  writeFileSync(join(out, 'release-monitor.pub.pem'), pub, { mode: 0o644 })
  console.log(`monitor key ${keyId(pub)} written to ${out} (the private key is never printed). Paste release-monitor.pub.pem into Admin > Release checks > Settings.`)
}

const command = process.argv[2]
const commands = { verify, run, keygen }
if (!commands[command]) {
  console.error('usage: node release-monitor.mjs verify|run|keygen ... (see the top of this file)')
  process.exit(2)
}
Promise.resolve(commands[command]()).catch((error) => {
  console.error(error.message)
  process.exit(1)
})
