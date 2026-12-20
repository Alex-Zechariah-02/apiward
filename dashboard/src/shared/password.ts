// The gateway's password rule (internal/admin/password.go, passwordProblem),
// with its bounds from the generated contract. Forms check it
// before sending; only the gateway checks its list of common passwords.

import { maxPasswordBytes, minPasswordChars } from './contract'

export const passwordHint = `At least ${minPasswordChars} characters; not a commonly used password.`

// passwordLength says what is wrong with a typed password's length, or
// undefined when it is empty or within the rule.
export function passwordLength(password: string): string | undefined {
  if (password === '') return undefined
  if ([...password].length < minPasswordChars) return `Use at least ${minPasswordChars} characters.`
  if (new TextEncoder().encode(password).length > maxPasswordBytes) return `Use at most ${maxPasswordBytes} bytes: fewer characters, or fewer accented or non-Latin ones.`
  return undefined
}
