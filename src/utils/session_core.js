/* Shared with rustdesk-api-web/src/utils/session_core.js. Keep these copies identical. */
(function (root) {
  'use strict';

  class SessionError extends Error {
    constructor(terminal) {
      super(terminal ? '登录已过期，请重新登录' : '暂时无法续期登录，请稍后重试');
      this.terminal = terminal;
    }
  }

  function createSession(options = {}) {
    const storage = options.storage || root.localStorage;
    const rawFetch = options.fetch || root.fetch.bind(root);
    const crypto = options.crypto || root.crypto;
    const clock = options.now || (() => Date.now());
    const api = () => {
      const value = new URL(options.api ? options.api() : (storage.getItem('api-server') || root.location.origin));
      if (!['http:', 'https:'].includes(value.protocol) || value.username || value.password || value.search || value.hash) {
        throw new SessionError(true);
      }
      return value.href.replace(/\/+$/, '');
    };
    const key = () => `rustdesk:session:v1:${api()}`;
    const versionKey = () => `${key()}:generation`;
    const version = () => storage.getItem(versionKey()) || '';
    const uuid = () => crypto.randomUUID ? crypto.randomUUID() :
      Array.from(crypto.getRandomValues(new Uint8Array(16)), value => value.toString(16).padStart(2, '0')).join('');
    let memory = null;
    let inflight = null;

    function notify() {
      if (root.dispatchEvent && root.CustomEvent) root.dispatchEvent(new root.CustomEvent('rustdesk-session'));
    }

    function current() {
      let value = memory;
      if (!value || value.remember || value.generation !== version()) {
        try { value = JSON.parse(storage.getItem(key()) || 'null'); } catch (_) { value = null; }
      }
      if (!value || value.api_server !== api() || value.generation !== version()) return null;
      return value;
    }

    function persist(value) {
      memory = value;
      storage.setItem('rustdesk:session:issuer', value.api_server);
      if (value.remember) storage.setItem(key(), JSON.stringify(value));
      else storage.removeItem(key());
      if (value.remember) {
        storage.setItem('access_token', value.access_token);
        storage.setItem('option:local:access_token', value.access_token);
      } else {
        storage.removeItem('access_token');
        storage.removeItem('option:local:access_token');
      }
      notify();
    }

    function clear() {
      storage.setItem(versionKey(), uuid());
      memory = null;
      storage.removeItem(key());
      for (const name of ['access_token', 'option:local:access_token', 'option:local:user_info']) storage.removeItem(name);
      notify();
    }

    function beginLogin() {
      const previous = current();
      const generation = uuid();
      storage.setItem(versionKey(), generation);
      if (previous) persist({ ...previous, generation });
      return generation;
    }

    function acceptLogin(body, remember = true, generation = version(), refreshing = false) {
      const token = body && (body.access_token || body.token);
      if (!token || generation !== version()) return false;
      const value = {
        generation, api_server: api(), remember,
        cache_id: refreshing ? current()?.cache_id || uuid() : uuid(),
        access_token: token, refresh_token: body.refresh_token || '',
        session_id: body.session_id || '', expires_at: Number(body.expires_at || 0),
        refresh_expires_at: Number(body.refresh_expires_at || 0),
      };
      if (value.refresh_token && (!value.session_id || !value.expires_at || !value.refresh_expires_at)) {
        throw new SessionError(true);
      }
      value.refresh_after = value.expires_at - Math.min(300, Math.max(1, (value.expires_at - clock() / 1000) / 5));
      persist(value);
      return true;
    }

    async function requestId(token) {
      const bytes = new TextEncoder().encode(`rustdesk-refresh-v1:${token}`);
      const digest = await crypto.subtle.digest('SHA-256', bytes);
      return Array.from(new Uint8Array(digest), value => value.toString(16).padStart(2, '0')).join('');
    }

    async function sessionRequest(path, body, issuer) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 10000);
      try {
        return await rawFetch(`${issuer}/api/session/${path}`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body), signal: controller.signal,
          credentials: 'omit', cache: 'no-store', redirect: 'error',
        });
      } finally { clearTimeout(timer); }
    }

    async function rotate(force) {
      const before = current();
      if (!before || !before.refresh_token) return token();
      if (!force && clock() / 1000 < before.refresh_after) return before.access_token;
      if (clock() / 1000 >= before.refresh_expires_at) { clear(); throw new SessionError(true); }
      let response;
      try {
        response = await sessionRequest('refresh', {
          session_id: before.session_id, refresh_token: before.refresh_token,
          request_id: await requestId(before.refresh_token),
        }, before.api_server);
      } catch (_) { throw new SessionError(false); }
      const after = current();
      if (!after || after.generation !== before.generation) {
        throw new SessionError(false);
      }
      if (after.refresh_token !== before.refresh_token) return after.access_token;
      if (response.status === 401 || response.status === 403) { clear(); throw new SessionError(true); }
      if (!response.ok) throw new SessionError(false);
      let body;
      try { body = await response.json(); } catch (_) { throw new SessionError(false); }
      if (body.session_id !== before.session_id || !body.refresh_token || !body.access_token ||
          !Number.isFinite(body.expires_at) || !Number.isFinite(body.refresh_expires_at)) throw new SessionError(false);
      if (!acceptLogin(body, before.remember, before.generation, true)) throw new SessionError(false);
      return body.access_token;
    }

    function ensureToken(force = false, previousToken = '') {
      if (inflight) return inflight;
      const locks = options.locks || (root.navigator && root.navigator.locks);
      const before = current();
      const refresh = () => {
        const latest = current();
        const alreadyRotated = before && latest && before.refresh_token !== latest.refresh_token;
        const stillCurrent = !previousToken || (latest && latest.access_token === previousToken);
        return rotate(force && !alreadyRotated && stillCurrent);
      };
      inflight = Promise.resolve().then(() => locks ? locks.request(key(), refresh) : refresh())
        .finally(() => { inflight = null; });
      return inflight;
    }

    async function logout() {
      const before = current();
      clear();
      if (!before || !before.refresh_token) return;
      try {
        await sessionRequest('logout', { session_id: before.session_id, refresh_token: before.refresh_token }, before.api_server);
      } catch (_) { /* Local logout is complete even if the API is offline. */ }
    }

    function token() {
      const value = current();
      if (value) return value.access_token;
      const issuer = storage.getItem('rustdesk:session:issuer');
      if (issuer && issuer !== api()) return '';
      return storage.getItem('access_token') || storage.getItem('option:local:access_token') || '';
    }

    function cacheKey() {
      const value = current();
      return value && value.refresh_token && value.cache_id
        ? `refresh-v1:${value.api_server}:${value.session_id}:${value.cache_id}` : token();
    }

    function cacheBody(body, saving) {
      try {
        const value = JSON.parse(body);
        const expected = saving ? token() : cacheKey();
        if (expected && value.access_token === expected) {
          value.access_token = saving ? cacheKey() : token();
          return JSON.stringify(value);
        }
      } catch (_) { /* Preserve existing invalid-cache handling. */ }
      return body;
    }

    function isApi(value) {
      try {
        const target = new URL(value, root.location && root.location.href);
        const base = new URL(api());
        return target.origin === base.origin && target.pathname.startsWith(`${base.pathname.replace(/\/+$/, '')}/api/`);
      } catch (_) { return false; }
    }

    function installHttpHooks() {
      root.fetch = async function (input, init) {
        const original = input instanceof Request ? new Request(input, init) :
          new Request(new URL(input, root.location.href), init);
        if (!isApi(original.url) || /\/api\/session\//.test(original.url)) return rawFetch(input, init);
        const login = /\/api\/login(?:\?|$)/.test(original.url) && original.method === 'POST';
        const exiting = /\/api\/logout(?:\?|$)/.test(original.url);
        if (exiting) void logout();
        const generation = login ? beginLogin() : version();
        const headers = new Headers(original.headers);
        headers.set('X-RustDesk-Session', 'refresh-v1');
        const authenticated = headers.has('Authorization') && !login && !exiting;
        if (authenticated) {
          const fresh = await ensureToken();
          if (generation !== version()) throw new SessionError(false);
          if (fresh) headers.set('Authorization', `Bearer ${fresh}`);
        }
        let response = await rawFetch(new Request(original.clone(), { headers }));
        if ((authenticated || login) && generation !== version()) throw new SessionError(false);
        if (response.status === 401 && authenticated) {
          const fresh = await ensureToken(true, headers.get('Authorization').replace(/^Bearer /, ''));
          if (generation !== version()) throw new SessionError(false);
          if (fresh && headers.get('Authorization') !== `Bearer ${fresh}`) {
            headers.set('Authorization', `Bearer ${fresh}`);
            response = await rawFetch(new Request(original.clone(), { headers }));
            if (generation !== version()) throw new SessionError(false);
          }
        }
        if (login && response.ok) {
          const body = await response.clone().json().catch(() => null);
          if (body && body.type === 'access_token' && body.access_token) {
            const sent = await original.clone().json().catch(() => ({}));
            if (!acceptLogin(body, sent.autoLogin !== false, generation)) throw new SessionError(false);
          }
        }
        return response;
      };

      const prototype = root.XMLHttpRequest && root.XMLHttpRequest.prototype;
      if (!prototype) return;
      const open = prototype.open;
      const setHeader = prototype.setRequestHeader;
      const send = prototype.send;
      const abort = prototype.abort;
      const requests = new WeakMap();
      const observed = new WeakSet();
      function fail(xhr, request, type = 'error') {
        if (request.cancelled) return;
        request.cancelled = true;
        abort.call(xhr);
        request.synthetic = true;
        xhr.dispatchEvent(new root.ProgressEvent(type));
        xhr.dispatchEvent(new root.ProgressEvent('loadend'));
        request.synthetic = false;
      }
      function restoreHeaders(xhr, request, fresh) {
        for (const [name, value] of Object.entries(request.headers)) {
          const authenticated = /^(authorization|api-token)$/.test(name);
          setHeader.call(xhr, name, fresh && authenticated ? (name === 'authorization' ? `Bearer ${fresh}` : fresh) : value);
        }
        setHeader.call(xhr, 'X-RustDesk-Session', 'refresh-v1');
      }
      function observe(xhr) {
        if (observed.has(xhr)) return;
        observed.add(xhr);
        for (const type of ['readystatechange', 'load', 'loadend']) xhr.addEventListener(type, event => {
          const request = requests.get(xhr);
          if (!request || !request.managed || request.synthetic) return;
          if (request.cancelled || request.retrying) { event.stopImmediatePropagation(); return; }
          if (xhr.readyState !== 4) return;
          if (request.generation !== version()) {
            event.stopImmediatePropagation();
            fail(xhr, request);
            return;
          }
          if (type !== 'readystatechange') return;
          if (request.login && xhr.status >= 200 && xhr.status < 300) {
            try {
              const data = xhr.responseType === 'json' ? xhr.response : JSON.parse(xhr.responseText);
              const sent = typeof request.body === 'string' ? JSON.parse(request.body) : {};
              if (data.type === 'access_token' && data.access_token &&
                  !acceptLogin(data, sent.autoLogin !== false, request.generation)) throw new SessionError(false);
            } catch (_) { event.stopImmediatePropagation(); fail(xhr, request); }
          } else if (request.authenticated && request.async && xhr.status === 401 && !request.retried) {
            event.stopImmediatePropagation();
            request.retrying = true;
            request.retried = true;
            ensureToken(true, request.token).then(fresh => {
              if (request.cancelled) return;
              if (version() !== request.generation) throw new SessionError(false);
              request.retrying = false;
              if (!fresh || fresh === request.token) {
                request.synthetic = true;
                for (const name of ['readystatechange', 'load', 'loadend']) xhr.dispatchEvent(new root.ProgressEvent(name));
                request.synthetic = false;
                return;
              }
              const responseType = xhr.responseType, timeout = xhr.timeout, credentials = xhr.withCredentials;
              open.call(xhr, request.method, request.url, request.async, ...request.rest);
              xhr.responseType = responseType; xhr.timeout = timeout; xhr.withCredentials = credentials;
              restoreHeaders(xhr, request, fresh);
              request.token = fresh;
              send.call(xhr, request.body);
            }).catch(() => fail(xhr, request));
          }
        }, true);
      }
      prototype.open = function (method, url, async = true, ...rest) {
        const previous = requests.get(this);
        if (previous) previous.cancelled = true;
        requests.set(this, { method: String(method).toUpperCase(), url: String(url), async, rest, headers: {} });
        observe(this);
        return open.call(this, method, url, async, ...rest);
      };
      prototype.setRequestHeader = function (name, value) {
        const request = requests.get(this);
        if (request && isApi(request.url) && !/\/api\/session\//.test(request.url)) {
          const key = name.toLowerCase();
          request.headers[key] = request.headers[key] ? `${request.headers[key]}, ${value}` : value;
          return;
        }
        return setHeader.call(this, name, value);
      };
      prototype.abort = function () {
        const request = requests.get(this);
        if (request && request.managed && !request.sent) { fail(this, request, 'abort'); return; }
        if (request) { request.cancelled = true; request.managed = false; }
        return abort.call(this);
      };
      prototype.send = function (body) {
        const request = requests.get(this);
        if (!request || !isApi(request.url) || /\/api\/session\//.test(request.url)) return send.call(this, body);
        request.login = /\/api\/login(?:\?|$)/.test(request.url) && request.method === 'POST';
        const exiting = /\/api\/logout(?:\?|$)/.test(request.url);
        if (exiting) void logout();
        request.generation = request.login ? beginLogin() : version();
        request.managed = true;
        request.body = body;
        request.authenticated = !request.login && !exiting && !!(request.headers.authorization || request.headers['api-token']);
        const start = fresh => {
          if (request.cancelled) return;
          if (request.generation !== version()) { fail(this, request); return; }
          restoreHeaders(this, request, fresh);
          request.token = fresh;
          request.sent = true;
          send.call(this, body);
        };
        if (!request.async || !request.authenticated) return start('');
        ensureToken().then(start).catch(() => fail(this, request));
      };
    }

    return { current, token, cacheKey, cacheBody, version, beginLogin, acceptLogin, ensureToken, logout, clear, isApi, installHttpHooks };
  }

  root.createRustDeskSession = createSession;
})(typeof window === 'undefined' ? globalThis : window);
