// One place sets each style: a declaration that a later rule with the same
// selector replaces misleads whoever edits it, so the Dashboard's own style
// sheets hold none.

import { readFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'
import { dead } from './css'

const sheet = (text: string) => dead([{ name: 'a.css', text }])

test('a declaration is dead only when the same selector sets it again later in the same place', () => {
  expect(sheet('a { color: red; color: blue }')).toEqual(['a.css: a | color: red'])
  expect(sheet('a, b { color: red } b { margin: 0; color: blue } a { color: blue }')).toEqual(['a.css: a, b | color: red'])
  expect(dead([{ name: 'a.css', text: 'a { color: red }' }, { name: 'b.css', text: 'a { color: blue }' }])).toEqual(['a.css: a | color: red'])
  const live = [
    'a, b { color: red } b { color: blue }',
    'a { color: red } @media (width < 1px) { a { color: blue } }',
    'a { color: red !important } a { color: blue }',
    'a { color: red } a:is(b, c) { color: blue }',
    '@font-face { src: url("a;b") } @font-face { src: url("c") }',
  ]
  for (const text of live) expect(sheet(text), text).toEqual([])
})

test('no style of the Dashboard is set and then replaced', () => {
  // main.tsx imports every sheet, and its order is the order of the cascade.
  const main = readFileSync('src/main.tsx', 'utf8')
  const sheets = [...main.matchAll(/^import '\.\/(.+\.css)'$/gm)].map(([, name]) => ({ name, text: readFileSync(`src/${name}`, 'utf8') }))
  expect(sheets.length).toBeGreaterThan(1)
  expect(dead(sheets)).toEqual([])
})
