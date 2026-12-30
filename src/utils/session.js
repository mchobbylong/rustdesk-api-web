import './session_core.js'

const endpoint = new URL(import.meta.env.VITE_SERVER_API, window.location.origin)
endpoint.pathname = endpoint.pathname.replace(/\/api\/admin\/?$/, '')

export const accountSession = window.createRustDeskSession({ api: () => endpoint.href })

export function checkSessionGeneration (generation) {
  if (accountSession.version() !== generation) throw new Error('登录账号已变化，请重试')
}
