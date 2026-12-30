# Refreshable browser sessions

Deploy this frontend with the matching `mchobbylong/rustdesk-api` extension and
its complete Web Client resources. Log in once after upgrading. Password login,
OIDC and registration opt into `X-RustDesk-Session: refresh-v1`; older API responses
remain supported. The API controls the one-hour access and rolling 90-day refresh
defaults. Guest sharing and permission settings are unchanged.

`src/utils/session_core.js` must remain byte-for-byte identical to the API's
`resources/web/session_core.js`. The admin imports it without installing network
hooks; Axios interceptors refresh before authenticated requests and retry once
with a new token on an authentication failure. The compiled Web Client uses the
same module through `session_bootstrap.js`, including fetch/XHR hooks.

Records are scoped by the canonical API URL. Same-origin admin/Web Client tabs
share one stored session; Web Locks serializes rotations where supported, and
the API's bounded idempotent retry supports the fallback. Token rotation updates
the short-token keys used by both applications. Login generations prevent stale
responses from restoring a logout or replacing a newer account. The Web Client
popup is opened before awaiting refresh, then receives its login through same-origin
storage after user verification; credentials never appear in the navigation URL.

Temporary refresh failures keep the session. Revocation/inactivity requires a
new login. Logout clears local storage immediately and attempts remote revocation
even when the access JWT has expired. Network failure cannot guarantee remote
revocation; retry from an online session or revoke it in the admin console.
The route guard preserves a refreshable session when user-info loading fails
temporarily. Web Client cache ownership stays stable across JWT rotation and is
reset for a different login.

Run `npm test` and `npm run build`. Browser checks use the existing Playwright
scripts plus an isolated synthetic API: verify login, expiry, two concurrent tabs,
logout during an outstanding request and a new Web Client connection after expiry.
No production account or token is needed. Do not log login/refresh responses.
