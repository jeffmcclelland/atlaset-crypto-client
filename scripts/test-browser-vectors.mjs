import { chromium } from 'playwright'
import { createServer } from 'vite'

const server = await createServer({
  root: process.cwd(),
  logLevel: 'silent',
  server: { host: '127.0.0.1', port: 0, strictPort: false },
})

let browser
try {
  await server.listen()
  const address = server.httpServer?.address()
  if (!address || typeof address === 'string') throw new Error('Vite did not expose a local port')
  browser = await chromium.launch({ headless: true })
  const page = await browser.newPage()
  const browserErrors = []
  page.on('pageerror', (error) => browserErrors.push(error.message))
  await page.goto(`http://127.0.0.1:${address.port}/test/browser/recovery-vectors.html`)
  const result = await page.evaluate(() => window.__atlasetVectorResult)
  if (!result?.ok) throw new Error(result?.error ?? browserErrors.join('; ') ?? 'Browser proof failed')
  if (browserErrors.length > 0) throw new Error(browserErrors.join('; '))
  console.log(JSON.stringify({ browser: 'chromium', checks: result.checks }, null, 2))
} finally {
  await browser?.close()
  await server.close()
}
