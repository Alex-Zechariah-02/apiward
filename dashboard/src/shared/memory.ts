// Typed in-memory state shared across Dashboard views while signed in.
// Each entry is addressed by a unique MemoryKey<T> that binds key identity to
// its value type; signing out creates a new store and nothing goes to storage.

import { createContext, useContext, useState } from 'react'

export interface MemoryKey<T> {
  readonly id: symbol
  readonly _type?: (value: T) => T
}

export function memoryKey<T>(label: string): MemoryKey<T> {
  return { id: Symbol(label) }
}

export interface Memory {
  has<T>(key: MemoryKey<T>): boolean
  get<T>(key: MemoryKey<T>): T | undefined
  set<T>(key: MemoryKey<T>, value: T): void
  delete<T>(key: MemoryKey<T>): void
}

export function createMemory(): Memory {
  const entries = new Map<symbol, unknown>()
  return {
    has: (key) => entries.has(key.id),
    get: <T,>(key: MemoryKey<T>) => entries.get(key.id) as T | undefined,
    set: (key, value) => {
      entries.set(key.id, value)
    },
    delete: (key) => {
      entries.delete(key.id)
    },
  }
}

export const ViewMemory = createContext<Memory | null>(null)

export function useRemembered<T>(key: MemoryKey<T>, initial: NoInfer<T>): [T, (value: T) => void] {
  const memory = useContext(ViewMemory)
  const [value, setValue] = useState<T>(() => {
    if (!memory?.has(key)) return initial
    return memory.get(key) as T
  })
  const remember = (next: T) => {
    memory?.set(key, next)
    setValue(next)
  }
  return [value, remember]
}

// Hand-offs to the Blocking page, set by the page that asks (the request
// drawer, the Security Log): the account or client address to block. Blocking
// then opens its usual block confirmation for it.
export const blockHandoff = memoryKey<string>('block-account')
export const addressHandoff = memoryKey<string>('block-address')
