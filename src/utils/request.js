import axios from 'axios'
import { ElMessage } from 'element-plus'
import { getToken, removeToken } from '@/utils/auth'
import { useUserStore } from '@/store/user'
import { pinia } from '@/store'
import { useAppStore } from '@/store/app'
import { accountSession, checkSessionGeneration } from '@/utils/session'

// create an axios instance
const service = axios.create({
  baseURL: import.meta.env.VITE_SERVER_API,
  withCredentials: true, // send cookies when cross-domain requests
  timeout: 50000, // request timeout
})

// request interceptor
service.interceptors.request.use(
  async config => {
    if (!config.headers) {
      config.headers = {}
    }
    const generation = accountSession.version()
    const signingIn = /^\/(login|oidc\/auth(?:-query)?|user\/register)$/.test(config.url)
    let token = getToken()
    if (token && !signingIn) {
      token = await accountSession.ensureToken()
      checkSessionGeneration(generation)
    }
    config._sessionGeneration = generation
    config._sessionToken = signingIn ? '' : token
    config.headers['X-RustDesk-Session'] = 'refresh-v1'
    if (token) {
      config.headers['api-token'] = token
    }

    const app = useAppStore()
    const lang = app.setting.lang
    if (lang) {
      // console.log('lang', lang)
      config.headers['Accept-Language'] = lang
    }

    return config
  },
  error => {
    // do something with request error
    return Promise.reject(error)
  },
)

// response interceptor
service.interceptors.response.use(
  /**
   * If you want to get http information such as headers or status
   * Please return  response => response
   */

  /**
   * Determine the request status by custom code
   * Here is just an example
   * You can also judge the status by HTTP Status Code
   */
  async response => {
    const res = response.data
    checkSessionGeneration(response.config._sessionGeneration)
    if (res.code === 403) {
      const retry = await retrySession(response.config)
      if (retry) return retry
    }

    // for the endpoint /login-options
    // I'm not sure if this is a good idea
    if (Array.isArray(res)) {
      return res;
    }

    // if the custom code is not 20000, it is judged as an error.
    if (res.code !== 0) {
      ElMessage({
        message: res.message || 'error',
        type: 'error',
        duration: 5 * 1000,
      })

      if (res.code === 403) {
        removeToken()
        window.location.reload()
      }
      return Promise.reject(res)
    } else {
      return res
    }
  },
  async error => {
    if (error.config && error.config._sessionGeneration !== undefined) {
      checkSessionGeneration(error.config._sessionGeneration)
      if ([401, 403].includes(error.response?.status)) {
        const retry = await retrySession(error.config)
        if (retry) return retry
      }
    }
    if (error.code === 'ECONNABORTED'
      && error.message.indexOf('timeout') > -1) {
      error.message = 'Connection Time Out!'
    }
    ElMessage({
      message: error.message,
      type: 'error',
      duration: 5 * 1000,
    })
    return Promise.reject(error)
  },
)

async function retrySession (config) {
  if (!config._sessionToken || config._sessionRetry) return null
  const token = await accountSession.ensureToken(true, config._sessionToken)
  checkSessionGeneration(config._sessionGeneration)
  if (!token || token === config._sessionToken) return null
  return service({ ...config, _sessionRetry: true })
}

for (const event of ['storage', 'rustdesk-session']) {
  window.addEventListener(event, () => { useUserStore(pinia).token = getToken() })
}

export default service
