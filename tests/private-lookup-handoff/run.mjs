import { createHmac } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { verifyCandidate, verifyKnownAnswers } from './acceptance.mjs'

const vectors = JSON.parse(await readFile(new URL('vectors.json', import.meta.url), 'utf8'))
const [mode, file] = process.argv.slice(2)
if (mode === '--vectors') {
  // Public synthetic known answers only. No account or package secrets.
  const key = Uint8Array.from({ length: 32 }, (_, i) => i)
  const count = await verifyKnownAnswers(({ ownerId }, input) => {
    const parts = {
      item_label: [input.category],
      document_folder_name: [input.mapId, input.parentId],
      map_tag_name: [input.mapId],
      map_view_name: [input.mapId],
      map_view_group_name: [input.viewId],
      relationship_role: [input.mapId, input.lowId, input.highId, input.direction],
    }[input.kind]
    const text = input.value.trim().replace(/\s+/gu, ' ').toLowerCase()
    const bytes = ['atlaset-private-lookup-v1', input.kind, ownerId, ...parts, text].join('\u001f')
    return createHmac('sha256', key).update(bytes).digest('hex')
  }, vectors)
  console.log(count, 'known answers verified (fixtures only)')
} else if (file && mode === '--browser') {
  const { chromium } = await import('playwright')
  const browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {})
  try {
    const page = await browser.newPage()
    // Synthetic loopback origin for Web Crypto. All requests are intercepted locally.
    await page.route('**/*', route => route.request().isNavigationRequest()
      ? route.fulfill({ contentType: 'text/html', body: '<!doctype html>' }) : route.abort())
    await page.goto('http://127.0.0.1/')
    await page.addScriptTag({ path: resolve(file) })
    await page.addScriptTag({ content: 'window.runChecks = ' + verifyCandidate.toString() })
    const count = await page.evaluate(data => window.runChecks(window.__ATLASSET_CRYPTO_RELEASE__?.api, data), vectors)
    console.log(count, 'browser checks passed')
  } finally {
    await browser.close()
  }
} else if (file && (mode === '--module' || mode === '--bundle')) {
  if (mode === '--bundle') {
    globalThis.self = globalThis
    globalThis.window = globalThis
  }
  const module = await import(pathToFileURL(resolve(file)).href)
  const api = mode === '--module' ? (module.api ?? module) : globalThis.__ATLASSET_CRYPTO_RELEASE__?.api
  console.log(await verifyCandidate(api, vectors), 'Node checks passed')
} else {
  throw new Error('Use --vectors, --module <entry.mjs>, --bundle <browser.js> or --browser <browser.js>')
}
