// The DNS, hosting-account and certificate checks: READ-ONLY API tokens, a saved snapshot to compare with, every change
// reported. Nothing here can change anything at Cloudflare, Hetzner or anywhere else.
import { sha256Hex } from './release.mjs'
import { getJson } from './http.mjs'

const CF = 'https://api.cloudflare.com/client/v4'
const HETZNER = 'https://api.hetzner.cloud/v1'

/** One DNS record as compared (what matters for where traffic and mail go). */
export function recordKey(r) {
  return `${r.type} ${String(r.name).toLowerCase()} ${r.content} ttl=${r.ttl} proxied=${Boolean(r.proxied)}`
}

/** The differences between two snapshots of DNS records (as recordKey lines). */
export function diffRecords(before, after) {
  const a = new Set(before)
  const b = new Set(after)
  const items = []
  for (const line of after) if (!a.has(line)) items.push({ what: 'DNS record added or changed', detail: line })
  for (const line of before) if (!b.has(line)) items.push({ what: 'DNS record removed or changed', detail: line })
  return items
}

/** DNS: the zone's records (Cloudflare, token with Zone > DNS > Read), CAA and the domain's transfer lock (public DNS
 *  over HTTPS and RDAP). The first run saves the baseline. */
export async function checkDns(config, state) {
  const dns = config.dns
  // `items` = changes since the last run (each reported once); `standing` = protections not set yet (reported every run,
  // but they do not make the run fail - the alert channel tells them once).
  const items = []
  const standing = []
  const res = await getJson(`${CF}/zones/${encodeURIComponent(dns.zoneId)}/dns_records?per_page=500`, process.env[dns.tokenEnv])
  const records = (res?.result ?? []).map(recordKey).sort()
  const previous = state.dnsRecords ?? null
  if (previous) items.push(...diffRecords(previous, records))
  state.dnsRecords = records

  if (dns.requireCaa !== false) {
    const caa = await getJson(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(dns.domain)}&type=CAA`, null,
      { accept: 'application/dns-json' })
    const answers = (caa?.Answer ?? []).filter((a) => a.type === 257).map((a) => String(a.data))
    if (answers.length === 0) standing.push({ what: 'Not set: CAA', detail: `${dns.domain} names no certificate authority (any authority may issue certificates)` })
    for (const allowed of dns.allowedCaa ?? []) {
      if (answers.length > 0 && !answers.some((a) => a.includes(allowed))) standing.push({ what: 'Not set: CAA', detail: `${allowed} is not in the CAA records` })
    }
  }

  if (dns.requireTransferLock !== false) {
    try {
      const rdap = await getJson(`https://rdap.org/domain/${encodeURIComponent(dns.domain)}`, null, { follow: true })
      const status = (rdap?.status ?? []).map((s) => String(s).toLowerCase())
      if (!status.some((s) => s.includes('transfer prohibited'))) {
        standing.push({ what: 'Not set: transfer lock', detail: `${dns.domain} has no transfer lock (registrar: client transfer prohibited)` })
      }
    } catch (error) {
      standing.push({ what: 'transfer lock', detail: `could not be read (${error.message})` })
    }
  }

  const tail = standing.length ? `; ${standing.length} protection(s) not set` : ''
  return {
    ok: items.length === 0,
    summary: !previous
      ? `Baseline saved: ${records.length} DNS records${tail}`
      : items.length === 0 ? `${records.length} DNS records, no change${tail}` : `${items.length} DNS change(s)${tail}`,
    items: [...items, ...standing].slice(0, 20),
    standing,
  }
}

/** Hosting and DNS accounts: Cloudflare's audit log (token with Account > Audit Logs > Read) and Hetzner Cloud's
 *  resource actions, SSH keys and firewall rules (a READ-ONLY project token). Every new entry since the last run is
 *  reported - sign-ins and changes alike - so nothing changes unseen. */
export async function checkHosting(config, state, now = new Date()) {
  const items = []
  const since = state.hostingSince ?? new Date(now.getTime() - 60 * 60 * 1000).toISOString()

  if (config.cloudflare?.accountId) {
    const url = `${CF}/accounts/${encodeURIComponent(config.cloudflare.accountId)}/audit_logs?since=${encodeURIComponent(since)}&per_page=100&direction=asc`
    const res = await getJson(url, process.env[config.cloudflare.tokenEnv])
    for (const e of res?.result ?? []) {
      const who = e?.actor?.email ?? e?.actor?.type ?? 'someone'
      items.push({
        what: `Cloudflare: ${e?.action?.type ?? 'change'}`,
        detail: `${who} from ${e?.actor?.ip ?? 'an unknown address'} at ${e?.when ?? '?'}${e?.resource?.type ? ` (${e.resource.type})` : ''}`,
      })
    }
  }

  if (config.hetzner?.tokenEnv) {
    const token = process.env[config.hetzner.tokenEnv]
    for (const kind of ['servers', 'firewalls', 'networks', 'primary_ips', 'floating_ips', 'volumes', 'load_balancers']) {
      const res = await getJson(`${HETZNER}/${kind}/actions?sort=started:desc&per_page=50`, token)
      for (const a of res?.actions ?? []) {
        if (a?.started && a.started > since) {
          items.push({ what: `Hetzner: ${a.command}`, detail: `${kind} ${a?.resources?.map((r) => r.id).join(',') ?? ''} at ${a.started} (${a.status})` })
        }
      }
    }
    const keys = await getJson(`${HETZNER}/ssh_keys?per_page=50`, token)
    const fingerprints = (keys?.ssh_keys ?? []).map((k) => `${k.name} ${k.fingerprint}`).sort()
    if (state.sshKeys) {
      for (const k of fingerprints) if (!state.sshKeys.includes(k)) items.push({ what: 'Hetzner: SSH key added', detail: k })
      for (const k of state.sshKeys) if (!fingerprints.includes(k)) items.push({ what: 'Hetzner: SSH key removed', detail: k })
    }
    state.sshKeys = fingerprints
    const walls = await getJson(`${HETZNER}/firewalls?per_page=50`, token)
    const rules = sha256Hex(JSON.stringify((walls?.firewalls ?? []).map((f) => [f.name, f.rules]).sort()))
    if (state.firewallRules && state.firewallRules !== rules) items.push({ what: 'Hetzner: firewall rules changed', detail: 'the Cloud Firewall rules differ from the last run' })
    state.firewallRules = rules
  }

  state.hostingSince = now.toISOString()
  return {
    ok: items.length === 0,
    summary: items.length === 0 ? 'No sign-in or change on the hosting and DNS accounts' : `${items.length} event(s) on the hosting and DNS accounts`,
    items: items.slice(0, 20),
  }
}

/** Certificates issued for our names (Certificate Transparency, crt.sh): a new certificate from an authority not in
 *  config.certificates.allowedIssuers is a problem; one from an allowed authority is reported as a fact. */
export async function checkCertificates(config, state) {
  const certs = config.certificates
  const items = []
  let newest = state.certMaxId ?? 0
  let unexpected = 0
  for (const domain of certs.domains) {
    const list = await getJson(`https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json&exclude=expired`, null, { timeoutMs: 60_000, follow: true })
    for (const c of Array.isArray(list) ? list : []) {
      if (!(Number(c.id) > (state.certMaxId ?? 0))) continue
      newest = Math.max(newest, Number(c.id))
      if (state.certMaxId === undefined) continue // the first run only remembers where it is
      const allowed = (certs.allowedIssuers ?? []).some((i) => String(c.issuer_name).includes(i))
      if (!allowed) unexpected++
      items.push({ what: allowed ? 'Certificate issued' : 'Certificate from an unexpected authority', detail: `${c.name_value} by ${c.issuer_name} (${c.not_before})` })
    }
  }
  const first = state.certMaxId === undefined
  state.certMaxId = newest
  return {
    ok: unexpected === 0,
    summary: first ? 'Baseline saved' : unexpected > 0 ? `${unexpected} certificate(s) from an unexpected authority` : `${items.length} new certificate(s), all from allowed authorities`,
    items: items.slice(0, 20),
  }
}
