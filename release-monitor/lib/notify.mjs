// Where the monitor's own alerts go - straight to the Owners, never through our servers: a Telegram bot, an ntfy topic,
// any webhook, and a dead-man's heartbeat (healthchecks.io or alike: it emails the Owners when the pings STOP, so a
// monitor that was switched off or cut off is noticed too). Every secret comes from an environment variable.
import { readFileSync } from 'node:fs'
import { sha256Hex, signV1 } from './release.mjs'
import { USER_AGENT } from './http.mjs'

const post = (url, body, headers = {}) => fetch(url, {
  method: 'POST',
  headers: { 'user-agent': USER_AGENT, ...headers },
  body,
  signal: AbortSignal.timeout(20_000),
})

/** The text of one alert: what was checked, where, and the first lines found. */
export function alertText(kind, place, result) {
  const lines = [`[release-monitor ${place}] ${kind}: ${result.summary}`]
  for (const item of result.items.slice(0, 8)) lines.push(`- ${item.what}: ${item.detail}`)
  return lines.join('\n')
}

/**
 * LAUNCH R2-7 - the result of a check that THREW (a bug, the runner's network gone): it could not check, which is not a
 * difference - reported as "ok, incomplete" so the platform alerts the Owners and pauses nothing (the L-3 rule), never
 * as "found something".
 */
export function crashResult(kind, error) {
  return {
    ok: true,
    incomplete: true,
    summary: `the ${kind} check could not run: ${error?.message ?? String(error)}`,
    items: [{ what: `${kind} check`, detail: 'not checked: the check stopped with an error' }],
  }
}

/** A key for "what this check found": the same findings give the same key, so the same problem is alerted once (and
 *  "back to normal" once). */
export function findingsKey(result) {
  return result.ok && !result.incomplete && !(result.standing?.length)
    ? 'ok'
    : sha256Hex(JSON.stringify(result.incomplete
      ? [result.ok, 'incomplete', result.summary, result.items]
      : [result.ok, result.summary, result.items]))
}

export async function sendAlert(config, text) {
  const alert = config.alert ?? {}
  const sent = []
  const token = alert.telegramBotTokenEnv && process.env[alert.telegramBotTokenEnv]
  const chat = alert.telegramChatIdEnv && process.env[alert.telegramChatIdEnv]
  if (token && chat) {
    await post(`https://api.telegram.org/bot${token}/sendMessage`, JSON.stringify({ chat_id: chat, text, disable_web_page_preview: true }),
      { 'content-type': 'application/json' })
    sent.push('telegram')
  }
  const ntfy = alert.ntfyUrlEnv && process.env[alert.ntfyUrlEnv]
  if (ntfy) {
    await post(ntfy, text, { title: 'Release monitor', priority: 'high' })
    sent.push('ntfy')
  }
  const hook = alert.webhookUrlEnv && process.env[alert.webhookUrlEnv]
  if (hook) {
    await post(hook, JSON.stringify({ text }), { 'content-type': 'application/json' })
    sent.push('webhook')
  }
  return sent
}

/** The heartbeat: a ping per run, "/fail" when the run found something (healthchecks.io's convention). */
export async function heartbeat(config, ok) {
  const url = config.alert?.heartbeatUrlEnv && process.env[config.alert.heartbeatUrlEnv]
  if (!url) return false
  await fetch(ok ? url : `${url.replace(/\/+$/, '')}/fail`, { headers: { 'user-agent': USER_AGENT }, signal: AbortSignal.timeout(10_000) })
  return true
}

/** The report the platform shows on its pages (signed with this place's monitor key; the platform only shows it). */
export function buildReport(kind, place, result, at = new Date()) {
  return JSON.stringify({
    format: 'fs-outside-report/v1',
    kind,
    place,
    at: at.toISOString(),
    ok: Boolean(result.ok),
    // LAUNCH R1 L-3: ok, but not everything could be checked - the platform alerts the Owners and pauses nothing
    ...(result.incomplete ? { incomplete: true } : {}),
    ...(result.release ? { release: result.release } : {}),
    ...(result.fingerprint ? { fingerprint: result.fingerprint } : {}),
    summary: String(result.summary ?? '').slice(0, 300),
    items: (result.items ?? []).slice(0, 20).map((i) => ({ what: String(i.what).slice(0, 200), detail: String(i.detail).slice(0, 400) })),
  })
}

export async function sendReport(config, kind, result) {
  const report = config.report
  if (!report?.url) return false
  const keyPem = report.keyFileEnv && process.env[report.keyFileEnv]
    ? readFileSync(process.env[report.keyFileEnv], 'utf8')
    : report.keyEnv && process.env[report.keyEnv]
  if (!keyPem) throw new Error('report.keyFileEnv / report.keyEnv names no monitor key')
  const text = buildReport(kind, config.place, result)
  const response = await post(report.url, JSON.stringify({ report: text, signature: signV1(text, keyPem) }),
    { 'content-type': 'application/json' })
  if (response.status !== 202) throw new Error(`the platform did not accept the report (${response.status})`)
  return true
}
