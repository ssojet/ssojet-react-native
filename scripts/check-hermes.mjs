// Compiles the bundles to Hermes bytecode with the same hermesc React Native
// uses, so syntax Hermes does not support fails here and not on a device.
// (Undeclared globals such as `require` and `setTimeout` are warnings: the
// React Native runtime provides them.)
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'

const require = createRequire(import.meta.url)
const root = dirname(require.resolve('hermes-compiler/package.json'))
const bin = {
  linux: 'linux64-bin/hermesc',
  darwin: 'osx-bin/hermesc',
  win32: 'win64-bin/hermesc.exe',
}[process.platform]
if (!bin) {
  console.log(`SKIP no hermesc for ${process.platform}`)
  process.exit(0)
}
const out = mkdtempSync(join(tmpdir(), 'ssojet-hermes-'))
let failed = false
try {
  for (const file of ['dist/index.cjs']) {
    try {
      execFileSync(join(root, 'hermesc', bin), ['-emit-binary', '-out', join(out, 'x.hbc'), file], {
        stdio: ['ignore', 'ignore', 'pipe'],
      })
      console.log(`OK   ${file} compiles with hermesc`)
    } catch (e) {
      failed = true
      console.log(`FAIL ${file}:\n${e.stderr}`)
    }
  }
} finally {
  rmSync(out, { recursive: true, force: true })
}
process.exit(failed ? 1 : 0)
