import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { webcrypto } from 'node:crypto'
import vm from 'node:vm'

const source = readFileSync(new URL('../src/utils/session_core.js', import.meta.url), 'utf8')
const origin = 'https://rustdesk.example.com'

function fixture (fetch) {
  const values = new Map()
  const storage = {
    getItem: key => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: key => values.delete(key),
  }
  let seconds = 1000
  const context = { URL, Request, Headers, Response, AbortController, TextEncoder, setTimeout, clearTimeout,
    crypto: webcrypto, localStorage: storage, location: { origin, href: origin + '/webclient/' }, fetch }
  vm.createContext(context)
  vm.runInContext(source, context)
  const create = () => context.createRustDeskSession({ now: () => seconds * 1000 })
  return { context, create, storage, advance: value => { seconds = value } }
}

function pair (suffix = 'first') {
  return { type: 'access_token', access_token: `access-${suffix}`, refresh_token: `refresh-${suffix}`,
    session_id: '42', expires_at: 4600, refresh_expires_at: 7777000 }
}

test('refresh is shared across tabs, retries a lost response, and keeps credentials on temporary failure', async () => {
  const requests = []
  let unavailable = false
  const f = fixture(async (_, options) => {
    requests.push(JSON.parse(options.body))
    await new Promise(resolve => setTimeout(resolve, 10))
    return new Response(JSON.stringify(pair('next')), { status: unavailable ? 503 : 200 })
  })
  const first = f.create(), second = f.create()
  first.acceptLogin(pair(), true, first.beginLogin())
  const cache = first.cacheBody(JSON.stringify({ access_token: first.token(), peers: ['example'] }), true)
  const owner = first.cacheKey()
  f.advance(4400)
  assert.deepEqual(await Promise.all([first.ensureToken(), second.ensureToken()]), ['access-next', 'access-next'])
  assert.equal(requests.length, 2)
  assert.equal(requests[0].request_id, requests[1].request_id)
  assert.equal(first.current().refresh_token, second.current().refresh_token)
  assert.equal(first.cacheKey(), owner)
  assert.equal(JSON.parse(first.cacheBody(cache, false)).access_token, 'access-next')
  assert.equal(await first.ensureToken(), 'access-next')
  assert.equal(await first.ensureToken(true, 'access-first'), 'access-next')
  assert.equal(requests.length, 2)
  unavailable = true
  await assert.rejects(first.ensureToken(true))
  assert.equal(first.current().refresh_token, 'refresh-next')
})

test('logout and account changes defeat late responses; inactive and revoked sessions require login', async () => {
  let release
  let handler = () => new Promise(resolve => { release = resolve })
  const f = fixture((...args) => handler(...args))
  const session = f.create()
  session.acceptLogin(pair(), true, session.beginLogin())
  const pending = session.ensureToken(true)
  while (!release) await new Promise(resolve => setTimeout(resolve, 1))
  const previous = session.version()
  session.clear()
  release(new Response(JSON.stringify(pair('late'))))
  await assert.rejects(pending)
  assert.equal(session.current(), null)
  assert.equal(session.acceptLogin(pair('stale-login'), true, previous), false)
  session.acceptLogin(pair(), false, session.beginLogin())
  assert.equal(f.create().current(), null)
  handler = async () => new Response('{}', { status: 401 })
  await assert.rejects(session.ensureToken(true), error => error.terminal)
  assert.equal(session.token(), '')
  session.acceptLogin(pair(), true, session.beginLogin())
  f.advance(7777001)
  await assert.rejects(session.ensureToken(), error => error.terminal)
  assert.equal(session.current(), null)
})

test('fetch captures login before the caller, retries one 401, and leaves old APIs and other origins usable', async () => {
  let requests = [], infoCalls = 0
  const f = fixture(async (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init)
    requests.push(request)
    const path = new URL(request.url).pathname
    if (path === '/api/login') return new Response(JSON.stringify(pair()))
    if (path === '/api/session/refresh') return new Response(JSON.stringify(pair('retried')))
    if (path === '/api/user/info') return new Response('{}', { status: ++infoCalls === 1 ? 401 : 200 })
    return new Response('{}')
  })
  const session = f.create()
  session.installHttpHooks()
  await f.context.fetch('/api/login', { method: 'POST', body: JSON.stringify({ autoLogin: true }) })
  assert.equal(session.token(), 'access-first')
  assert.equal(requests[0].headers.get('X-RustDesk-Session'), 'refresh-v1')
  assert.equal((await f.context.fetch('/api/user/info', { headers: { Authorization: 'Bearer stale' } })).status, 200)
  assert.equal(infoCalls, 2)
  assert.equal(requests.at(-1).headers.get('Authorization'), 'Bearer access-retried')
  await f.context.fetch('https://other.example.com/api/info')
  assert.equal(requests.at(-1).headers.get('X-RustDesk-Session'), null)
  session.acceptLogin({ access_token: 'legacy' }, true, session.beginLogin())
  requests = []
  assert.equal(await session.ensureToken(true), 'legacy')
  assert.equal(requests.length, 0)
})
