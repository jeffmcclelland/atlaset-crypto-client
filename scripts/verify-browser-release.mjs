import { releaseSummary, verifyBrowserRelease } from './browser-release-lib.mjs'

const releaseDir = process.argv[2] ?? 'browser-release'
const { manifest } = await verifyBrowserRelease({ releaseDir })
console.log(JSON.stringify(releaseSummary(manifest), null, 2))
