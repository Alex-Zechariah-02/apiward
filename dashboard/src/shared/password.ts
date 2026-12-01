// The gateway's password rule (internal/admin/password.go, validPassword):
// at least 15 characters and at most 256 bytes of UTF-8. Forms check it
// before sending; only the gateway checks its list of common passwords.

export const passwordHint = 'At least 15 characters; not a commonly used password.'

// passwordLength says what is wrong with a typed password's length, or
// undefined when it is empty or within the rule.
export function passwordLength(password: string): string | undefined {
  if (password === '') return undefined
  if ([...password].length < 15) return 'Use at least 15 characters.'
  if (new TextEncoder().encode(password).length > 256) return 'Use at most 256 bytes: fewer characters, or fewer accented or non-Latin ones.'
  return undefined
}
