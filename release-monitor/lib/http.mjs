// Small fetch helpers: a time limit, a size limit, no cookies, a plain user agent, never a secret in a log line.
import { request as httpRequest } from 'node:http'
import { request as httpsRequest } from 'node:https'

export const USER_AGENT = 'release-monitor/1'

/**
 * SMALLREL1 (1 Dec): GET `url` and read the bytes EXACTLY as sent - no decompression (Node's fetch undoes a
 * Content-Encoding, which would hide the precompressed copy the site really sends). Answers { status, headers, body }
 * like getBytes (headers.get(name) in lower case).
 */
export function getRawBytes(url, { maxBytes = 16 * 1024 * 1024, timeoutMs = 20_000, headers = {} } = {}) {
  const target = new URL(url)
  const send = target.protocol === 'https:' ? httpsRequest : target.protocol === 'http:' ? httpRequest : null
  if (!send) return Promise.reject(new Error(`${target.protocol} is not http or https`))
  return new Promise((resolve, reject) => {
    const req = send(target, {
      method: 'GET',
      headers: { 'user-agent': USER_AGENT, 'cache-control': 'no-cache', ...headers },
      signal: AbortSignal.timeout(timeoutMs),
    }, (res) => {
      const chunks = []
      let total = 0
      res.on('data', (chunk) => {
        total += chunk.length
        if (total > maxBytes) {
          res.destroy()
          reject(new Error(`${target.pathname} is larger than ${maxBytes} bytes`))
          return
        }
        chunks.push(chunk)
      })
      res.on('end', () => resolve({
        status: res.statusCode ?? 0,
        headers: { get: (name) => {
          const value = res.headers[String(name).toLowerCase()]
          return Array.isArray(value) ? value.join(', ') : (value ?? null)
        } },
        body: Buffer.concat(chunks),
      }))
      res.on('error', reject)
    })
    req.on('error', reject)
    req.end()
  })
}

/** GET `url` and read at most `maxBytes`; answers { status, headers, body } (body a Buffer). */
export async function getBytes(url, { maxBytes = 16 * 1024 * 1024, timeoutMs = 20_000, headers = {} } = {}) {
  const response = await fetch(url, {
    redirect: 'manual',
    headers: { 'user-agent': USER_AGENT, 'cache-control': 'no-cache', ...headers },
    signal: AbortSignal.timeout(timeoutMs),
  })
  const chunks = []
  let total = 0
  if (response.body) {
    for await (const chunk of response.body) {
      total += chunk.length
      if (total > maxBytes) {
        throw new Error(`${new URL(url).pathname} is larger than ${maxBytes} bytes`)
      }
      chunks.push(chunk)
    }
  }
  return { status: response.status, headers: response.headers, body: Buffer.concat(chunks) }
}

/** GET JSON from an API with a bearer token (the token is never printed). */
export async function getJson(url, token, { timeoutMs = 20_000, follow = false, accept = 'application/json' } = {}) {
  const response = await fetch(url, {
    redirect: follow ? 'follow' : 'manual',
    headers: {
      'user-agent': USER_AGENT,
      accept,
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    signal: AbortSignal.timeout(timeoutMs),
  })
  const text = await response.text()
  if (!response.ok) {
    throw new Error(`${new URL(url).host} answered ${response.status}`)
  }
  return JSON.parse(text)
}

/** Runs `work` over `items` with at most `limit` at once; answers the results in order. */
export async function mapLimited(items, limit, work) {
  const results = new Array(items.length)
  let next = 0
  const runners = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    while (next < items.length) {
      const i = next++
      results[i] = await work(items[i], i)
    }
  })
  await Promise.all(runners)
  return results
}
