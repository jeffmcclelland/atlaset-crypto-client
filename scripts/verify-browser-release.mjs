#!/usr/bin/env node
import { fileURLToPath } from 'node:url'
import { releaseSummary, verifyBrowserRelease } from './browser-release-verify-lib.mjs'

const releaseDir = process.argv[2] ?? fileURLToPath(new URL('../browser-release', import.meta.url))
const { manifest } = await verifyBrowserRelease({ releaseDir })
console.log(JSON.stringify(releaseSummary(manifest), null, 2))
