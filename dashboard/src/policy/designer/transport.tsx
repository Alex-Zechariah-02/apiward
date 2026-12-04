// How the gateway reaches a service at an https URL: the TLS profile that
// verifies it and the Host header it receives. The Designer reads the
// gateway's profiles once and provides them to both service-address forms.

import { createContext, useContext } from 'react'
import type { Upstream } from '../../shared/api'
import { bad, bool, isRecord, nullableStr, ok, str, type Decoder } from '../../shared/decode'
import { Field } from '../../shared/ui'

export interface ServiceProfile {
  id: string
  ca_pinned: boolean
  client_certificate: boolean
  client_certificate_expires_at: string | null
}

export const decodeServiceProfile: Decoder<ServiceProfile> = (raw) => {
  if (!isRecord(raw)) return bad
  const id = str(raw.id), ca_pinned = bool(raw.ca_pinned), client_certificate = bool(raw.client_certificate)
  const expires = nullableStr(raw.client_certificate_expires_at)
  return id !== undefined && ca_pinned !== undefined && client_certificate !== undefined && expires.ok
    ? ok({ id, ca_pinned, client_certificate, client_certificate_expires_at: expires.value }) : bad
}

// The gateway's profiles; null when they could not be read and undefined while
// they are read, neither of which is "none".
export const ProfilesContext = createContext<ServiceProfile[] | null | undefined>([])

// secure reports an https service address, the only kind with TLS settings.
export function secure(address: string): boolean {
  return address.startsWith('https://')
}

// profileLabel says what a profile proves, in a few words.
function profileLabel(profile: ServiceProfile): string {
  const parts = [profile.ca_pinned ? 'own CA' : 'public CAs', profile.client_certificate ? 'client certificate' : 'no client certificate']
  return `${profile.id} (${parts.join(', ')})`
}

export function TransportFields(props: {
  id: string
  upstream: Pick<Upstream, 'tls' | 'host'>
  editable?: boolean
  onChange: (patch: Pick<Upstream, 'tls' | 'host'>) => void
}) {
  const known = useContext(ProfilesContext)
  const profiles = known ?? []
  const unread = known === null ? ' The gateway’s profiles could not be read, so none are listed here.' : known === undefined ? ' The gateway’s profiles are still being read.' : ''
  const host = props.upstream.host ?? 'upstream'
  const listed = profiles.some((profile) => profile.id === props.upstream.tls)
  const disabled = props.editable === false
  return (
    <>
      <Field
        id={`${props.id}-tls`}
        label="TLS Profile"
        hint={`Which certificate authority the service’s certificate must come from, and the client certificate the gateway presents. Profiles are set in the gateway’s settings.${unread}`}
      >
        <select
          id={`${props.id}-tls`}
          className="input"
          value={props.upstream.tls ?? ''}
          disabled={disabled || known === undefined}
          onChange={(event) => props.onChange({ tls: event.target.value || undefined, host: props.upstream.host })}
        >
          <option value="">None (Public CAs)</option>
          {profiles.map((profile) => (
            <option key={profile.id} value={profile.id}>
              {profileLabel(profile)}
            </option>
          ))}
          {props.upstream.tls && !listed ? <option value={props.upstream.tls}>{props.upstream.tls} ({known ? 'not on this gateway' : 'profiles not read'})</option> : null}
        </select>
      </Field>
      <div className="field">
        <label id={`${props.id}-host`}>Host Header</label>
        <div className="segmented" role="group" aria-labelledby={`${props.id}-host`} aria-describedby={`${props.id}-host-hint`}>
          {(
            [
              ['inbound', 'Keep Client Host'],
              ['upstream', 'Use Service Host'],
            ] as const
          ).map(([value, label]) => (
            <button
              key={value}
              type="button"
              className="btn"
              aria-pressed={host === value}
              disabled={disabled}
              onClick={() => props.onChange({ tls: props.upstream.tls, host: value })}
            >
              {label}
            </button>
          ))}
        </div>
        <p className="hint" id={`${props.id}-host-hint`}>
          The host name the service receives with each request.
        </p>
      </div>
    </>
  )
}
