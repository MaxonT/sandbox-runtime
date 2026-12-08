import { describe, it, expect, beforeAll, afterAll, afterEach } from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  setPathFilterFoldingForTesting,
  wrapCommandWithSandboxMacOS,
  type MacOSSandboxParams,
} from '../../src/sandbox/macos-sandbox-utils.js'
import { quote } from '../../src/utils/shell-quote.js'
import { isMacOS, isWindows } from '../helpers/platform.js'

/**
 * Every rule's sibling `subpath` / `literal` filters are folded into one
 * anchored alternation regex per directory (chunked under the SBPL string
 * cap), not only the literal write denies #508 groups. The filters of one
 * rule are alternatives, so the folded rule must match exactly the paths
 * the unfolded one did; these tests pin the folded shape, the escaping and
 * chunking, the match set against the unfolded rendering, and (on macOS)
 * what sandbox-exec enforces with the folded profile.
 */

const BASE = isWindows ? '' : realpathSync(tmpdir())
const ROOT = join(BASE, 'seatbelt-fold-test-' + Date.now())

// Names a regex would misread if they were not escaped, a name with
// brackets (only reachable as a literal entry), a space, and non-ASCII.
const ODD_NAMES = [
  'odd.name+(1){2}^$|\\"q',
  'br[ab]ket',
  'with space',
  'funci\u00f3n-\u540d\u524d',
]

const READ_DENY = join(ROOT, 'read-denied')
const READ_ALLOWS = Array.from({ length: 12 }, (_, i) =>
  join(READ_DENY, `allow-${i}`),
)
const WRITE_ROOT = join(ROOT, 'write')
const WRITE_ALLOWS = [
  ...Array.from({ length: 12 }, (_, i) => join(WRITE_ROOT, `w-${i}`)),
  ...ODD_NAMES.map(n => join(WRITE_ROOT, n)),
]
// Read denies of the shape <dir>/n-<i>/secret: their move-blocking pins
// are sibling `literal` filters <dir>/n-<i>.
const PINNED = join(ROOT, 'pinned')
const READ_DENY_LEAVES = Array.from({ length: 8 }, (_, i) =>
  join(PINNED, `n-${i}`, 'secret'),
)
// Under a deep directory: enough names to need more than one chunk, and
// one valid (255-byte) name too long for any regex under this directory.
const LONG_DIR = join(ROOT, 'long', ...Array(3).fill('d'.repeat(200)))
const LONG_ALLOWS = Array.from({ length: 12 }, (_, i) =>
  join(LONG_DIR, `${String(i).padStart(2, '0')}-${'x'.repeat(40)}`),
)
const TOO_LONG = join(LONG_DIR, 'y'.repeat(250))
LONG_ALLOWS.push(TOO_LONG)

function params(command: string): MacOSSandboxParams {
  return {
    command,
    needsNetworkRestriction: false,
    readConfig: {
      denyOnly: [READ_DENY, ...READ_DENY_LEAVES],
      allowWithinDeny: [...READ_ALLOWS, ...LONG_ALLOWS],
    },
    writeConfig: {
      allowOnly: WRITE_ALLOWS.filter(p => !p.includes('[')),
      literalAllowOnly: WRITE_ALLOWS.filter(p => p.includes('[')),
      denyWithinAllow: [],
    },
  }
}

function profileOf(command = 'true'): string {
  return wrapCommandWithSandboxMacOS(params(command))
}

/** Every `(regex "…")` in `text`, as the regex source it carries. */
function regexSources(text: string): string[] {
  return (text.match(/\(regex ("(?:[^"\\]|\\.)*")\)/g) ?? []).map(
    f => JSON.parse(f.slice('(regex '.length, -1)) as string,
  )
}

/**
 * Whether the filters a rendering emits match `probe`: a JS reading of
 * the SBPL filters (`subpath` = the path or anything beneath it,
 * `literal` = the path, `regex` = the regex). Only the plain filters are
 * read; it is a model of the folding's input and output, not of Seatbelt.
 */
function plainFiltersMatch(text: string, probe: string): boolean {
  for (const m of text.matchAll(
    /\((subpath|literal|regex) ("(?:[^"\\]|\\.)*")\)/g,
  )) {
    const value = JSON.parse(m[2]) as string
    if (m[1] === 'subpath') {
      if (probe === value || probe.startsWith(value + '/')) return true
    } else if (m[1] === 'literal') {
      if (probe === value) return true
    } else if (new RegExp(value).test(probe)) {
      return true
    }
  }
  return false
}

describe.if(!isWindows)('macOS profile filter folding (profile text)', () => {
  afterEach(() => setPathFilterFoldingForTesting(true))

  it('folds sibling subpath filters of allow rules into one regex', () => {
    const profile = profileOf()
    for (const p of READ_ALLOWS) {
      expect(profile).not.toContain(`(subpath ${JSON.stringify(p)})`)
    }
    const names = READ_ALLOWS.map(p => p.slice(READ_DENY.length + 1))
    const folded = regexSources(profile).find(r =>
      r.startsWith(`^${READ_DENY.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/(`),
    )
    expect(folded).toBeDefined()
    expect(folded!.endsWith(')(/.*)?$')).toBe(true)
    for (const n of names) expect(folded).toContain(n)
  })

  it('folds write allows, escaping every regex metacharacter', () => {
    const profile = profileOf()
    for (const p of WRITE_ALLOWS) {
      expect(profile).not.toContain(`(subpath ${JSON.stringify(p)})`)
    }
    const folded = regexSources(profile).filter(r => r.includes('|w-3|'))
    expect(folded.length).toBeGreaterThan(0)
    const re = new RegExp(folded[0])
    for (const n of ODD_NAMES) {
      expect(re.test(join(WRITE_ROOT, n))).toBe(true)
      expect(re.test(join(WRITE_ROOT, n, 'deep', 'file'))).toBe(true)
    }
    // Read as a pattern, each odd name would match these; escaped it must not.
    for (const probe of [
      'oddXname+(1){2}^$|\\"q',
      'oddname1122q',
      'bra]ket',
      'brakket',
    ]) {
      expect(re.test(join(WRITE_ROOT, probe))).toBe(false)
    }
  })

  it('folds sibling literal filters into a regex with no subtree tail', () => {
    const profile = profileOf()
    for (let i = 0; i < READ_DENY_LEAVES.length; i++) {
      expect(profile).not.toContain(
        `(literal ${JSON.stringify(join(PINNED, `n-${i}`))})`,
      )
    }
    const pins = regexSources(profile).filter(
      r => r.includes('/pinned/(') && r.endsWith(')$'),
    )
    expect(pins.length).toBeGreaterThan(0)
    const re = new RegExp(pins[0])
    expect(re.test(join(PINNED, 'n-3'))).toBe(true)
    expect(re.test(join(PINNED, 'n-3', 'secret'))).toBe(false)
    expect(re.test(join(PINNED, 'n-3x'))).toBe(false)
  })

  it('chunks under the SBPL string cap and keeps over-long names literal', () => {
    const profile = profileOf()
    const longDirRe = LONG_DIR.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const chunks = regexSources(profile).filter(r =>
      r.startsWith(`^${longDirRe}/(`),
    )
    // Allow rule and move-blocking unlink rule each fold the same names.
    expect(chunks.length).toBeGreaterThan(1)
    for (const filter of profile.match(/\(regex "(?:[^"\\]|\\.)*"\)/g) ?? []) {
      // The regex string literal itself stays within the 900-byte budget
      // (sandbox-exec rejects strings over 1025 bytes).
      expect(Buffer.byteLength(filter) - '(regex )'.length).toBeLessThanOrEqual(
        900,
      )
    }
    // Each foldable name lands in exactly one chunk per rule.
    const allowChunks = chunks.filter(r => r.endsWith(')(/.*)?$'))
    for (const p of LONG_ALLOWS.filter(p => p !== TOO_LONG)) {
      const name = p.slice(LONG_DIR.length + 1)
      const holders = allowChunks.filter(r => r.includes(name))
      expect(holders.length).toBeGreaterThanOrEqual(1)
    }
    expect(profile).toContain(`(subpath ${JSON.stringify(TOO_LONG)})`)
    for (const r of chunks) expect(r).not.toContain('y'.repeat(250))
  })

  it('matches exactly what the unfolded rendering matched', () => {
    const folded = profileOf()
    setPathFilterFoldingForTesting(false)
    const unfolded = profileOf()
    setPathFilterFoldingForTesting(true)

    // Unfolded: one filter per path, as before the fold.
    for (const p of [...READ_ALLOWS, ...WRITE_ALLOWS]) {
      expect(unfolded).toContain(`(subpath ${JSON.stringify(p)})`)
    }
    expect(regexSources(folded).length).toBeGreaterThan(
      regexSources(unfolded).length,
    )

    const probes: string[] = [ROOT, READ_DENY, WRITE_ROOT, PINNED, LONG_DIR]
    for (const p of [
      ...READ_ALLOWS,
      ...WRITE_ALLOWS,
      ...LONG_ALLOWS,
      ...READ_DENY_LEAVES,
    ]) {
      probes.push(p, p + '/child', p + '/a/b', p + 'x', p.slice(0, -1))
      probes.push(join(p, '..', 'unlisted'))
    }
    for (let i = 0; i < 8; i++) probes.push(join(PINNED, `n-${i}`))

    // Compare rule by rule: the same rules in the same order, each matching
    // the same probes.
    const rules = (text: string) =>
      text
        .split(/\n(?=\((?:allow|deny) )/)
        .filter(r => /^\((allow|deny) /.test(r))
    const foldedRules = rules(folded)
    const unfoldedRules = rules(unfolded)
    expect(foldedRules.length).toBe(unfoldedRules.length)
    for (let i = 0; i < foldedRules.length; i++) {
      expect(foldedRules[i].split('\n')[0]).toBe(
        unfoldedRules[i].split('\n')[0],
      )
      for (const probe of probes) {
        expect([i, probe, plainFiltersMatch(foldedRules[i], probe)]).toEqual([
          i,
          probe,
          plainFiltersMatch(unfoldedRules[i], probe),
        ])
      }
    }
  })

  it('leaves fewer than four siblings unfolded', () => {
    const profile = wrapCommandWithSandboxMacOS({
      command: 'true',
      needsNetworkRestriction: false,
      readConfig: {
        denyOnly: [READ_DENY],
        allowWithinDeny: READ_ALLOWS.slice(0, 3),
      },
      writeConfig: undefined,
    })
    for (const p of READ_ALLOWS.slice(0, 3)) {
      expect(profile).toContain(`(subpath ${JSON.stringify(p)})`)
    }
  })
})

/**
 * The folded profile under sandbox-exec: each folded allow still opens
 * exactly its own path and subtree, a sibling sharing its prefix stays
 * closed, and a folded literal pin still blocks a rename.
 */
describe.if(isMacOS)('macOS profile filter folding (sandbox-exec)', () => {
  beforeAll(() => {
    for (const p of [...READ_ALLOWS, ...LONG_ALLOWS]) {
      mkdirSync(p, { recursive: true })
      writeFileSync(join(p, 'f'), 'ok\n')
    }
    mkdirSync(READ_ALLOWS[3] + 'x', { recursive: true })
    writeFileSync(join(READ_ALLOWS[3] + 'x', 'f'), 'secret\n')
    for (const p of WRITE_ALLOWS) mkdirSync(join(p, 'sub'), { recursive: true })
    mkdirSync(WRITE_ROOT + '/w-3x', { recursive: true })
    for (let i = 0; i < 8; i++) {
      mkdirSync(join(PINNED, `n-${i}`), { recursive: true })
      writeFileSync(join(PINNED, `n-${i}`, 'secret'), 's\n')
    }
  })

  afterAll(() => {
    if (existsSync(ROOT)) rmSync(ROOT, { recursive: true, force: true })
  })

  it('compiles and enforces the folded filters', () => {
    const q = (p: string) => quote([p])
    const script = [
      `cat ${q(join(READ_ALLOWS[3], 'f'))} >/dev/null && echo READ-ALLOWED`,
      `cat ${q(join(LONG_ALLOWS[5], 'f'))} >/dev/null && echo READ-LONG`,
      `cat ${q(join(TOO_LONG, 'f'))} >/dev/null && echo READ-TOO-LONG`,
      `cat ${q(join(READ_ALLOWS[3] + 'x', 'f'))} >/dev/null 2>&1 && echo READ-PREFIX-SIBLING`,
      `echo x > ${q(join(WRITE_ALLOWS[3], 'sub', 'f'))} && echo WROTE-ALLOWED`,
      // `.` in the folded `(/.*)?` tail must also cover a newline, the way
      // `subpath` covers any name beneath the path.
      `echo x > ${q(join(WRITE_ALLOWS[3], 'sub', 'new\nline'))} && echo WROTE-NEWLINE`,
      ...ODD_NAMES.map(
        (n, i) =>
          `echo x > ${q(join(WRITE_ROOT, n, 'sub', 'f'))} && echo WROTE-ODD-${i}`,
      ),
      `echo x > ${q(join(WRITE_ROOT, 'w-3x', 'f'))} 2>/dev/null && echo WROTE-PREFIX-SIBLING`,
      `echo x > ${q(join(WRITE_ROOT, 'oddXname+(1){2}^$|\\"q'))} 2>/dev/null && echo WROTE-UNESCAPED`,
      `mv ${q(join(PINNED, 'n-3'))} ${q(join(WRITE_ALLOWS[0], 'moved'))} 2>/dev/null && echo MOVED-PIN`,
    ].join('; ')
    const run = () =>
      spawnSync('/bin/bash', ['-c', profileOf(script)], {
        encoding: 'utf8',
        timeout: 30000,
      })
    const result = run()
    expect(result.error).toBeUndefined()
    const out = result.stdout
    // The same script under the unfolded profile prints the same verdicts.
    setPathFilterFoldingForTesting(false)
    try {
      expect(run().stdout).toBe(out)
    } finally {
      setPathFilterFoldingForTesting(true)
    }
    expect(out).toContain('READ-ALLOWED')
    expect(out).toContain('READ-LONG')
    expect(out).toContain('READ-TOO-LONG')
    expect(out).not.toContain('READ-PREFIX-SIBLING')
    expect(out).toContain('WROTE-ALLOWED')
    expect(out).toContain('WROTE-NEWLINE')
    for (let i = 0; i < ODD_NAMES.length; i++) {
      expect(out).toContain(`WROTE-ODD-${i}`)
    }
    expect(out).not.toContain('WROTE-PREFIX-SIBLING')
    expect(out).not.toContain('WROTE-UNESCAPED')
    expect(out).not.toContain('MOVED-PIN')
    expect(existsSync(join(PINNED, 'n-3', 'secret'))).toBe(true)
    expect(readFileSync(join(WRITE_ALLOWS[3], 'sub', 'f'), 'utf8')).toBe('x\n')
  })
})
