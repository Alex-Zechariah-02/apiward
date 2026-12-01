// The sidebar: page navigation by group, width, appearance and the signed-in administrator.

import { useState, type Dispatch, type SetStateAction } from 'react'
import { CaretDown, CaretRight, SidebarSimple, SignOut } from '@phosphor-icons/react'
import type { Permission, SessionInfo, Status } from '../shared/api'
import { Icon, type IconName } from './icons'
import { Brand } from './state'
import { setTheme, useTheme, type ThemeChoice } from './theme'
import { viewTitles, type View } from './views'

interface NavItem {
  id: View
  icon: IconName
  needs: Permission
}

// The views by job, each group opening and closing like a folder: watch
// the gateway, shape its policy, put changes live, control access, and
// administer it.
const navigation: { label: string; items: NavItem[] }[] = [
  {
    label: 'Monitor',
    items: [
      { id: 'overview', icon: 'overview', needs: 'read' },
      { id: 'live-traffic', icon: 'traffic', needs: 'read' },
      { id: 'security-log', icon: 'log', needs: 'read_history' },
      { id: 'apis', icon: 'apis', needs: 'read' },
    ],
  },
  {
    label: 'Policy',
    items: [
      { id: 'policy', icon: 'permit', needs: 'read' },
      { id: 'versions', icon: 'versions', needs: 'read' },
      { id: 'advice', icon: 'advice', needs: 'read' },
    ],
  },
  {
    label: 'Deploy',
    items: [
      { id: 'changes', icon: 'candidates', needs: 'read' },
      { id: 'temporary-rules', icon: 'overrides', needs: 'read' },
    ],
  },
  {
    label: 'Access',
    items: [
      { id: 'blocking', icon: 'blocking', needs: 'read' },
      { id: 'access-checker', icon: 'access', needs: 'read' },
    ],
  },
  {
    label: 'Administration',
    items: [
      { id: 'history', icon: 'history', needs: 'read_history' },
      { id: 'team', icon: 'team', needs: 'read' },
      { id: 'limits', icon: 'limits', needs: 'read' },
      { id: 'my-account', icon: 'account', needs: 'read' },
    ],
  },
]

const themeChoices: { value: ThemeChoice; label: string }[] = [
  { value: 'system', label: 'Auto' },
  { value: 'light', label: 'Light' },
  { value: 'dark', label: 'Dark' },
]

function ThemeSwitch() {
  const choice = useTheme()
  return (
    <div className="theme-switch" role="group" aria-label="Appearance">
      {themeChoices.map((option) => (
        <button key={option.value} type="button" aria-pressed={choice === option.value} onClick={() => setTheme(option.value)} title={option.value === 'system' ? 'Match this computer' : undefined}>
          {option.label}
        </button>
      ))}
    </div>
  )
}

// The sidebar starts wide, with labels and group names; narrowing it to the
// strip of icons is remembered in one localStorage key ("rail"), a display
// preference that grants nothing. Widening it again removes the key.
const sidebarKey = 'gateway.sidebar'
const railValue = 'rail'

export function readSidebar(): boolean {
  try {
    return localStorage.getItem(sidebarKey) !== railValue
  } catch {
    return true
  }
}

function saveSidebar(open: boolean) {
  try {
    if (open) localStorage.removeItem(sidebarKey)
    else localStorage.setItem(sidebarKey, railValue)
  } catch {
    // Storage refused: the choice lasts for this page only.
  }
}

// accessWord sums up an administrator's permissions in two words.
function accessWord(permissions: Permission[]): string {
  if (permissions.includes('manage_policy') && permissions.includes('manage_subjects') && permissions.includes('read_history')) return 'Full access'
  if (permissions.includes('manage_policy') || permissions.includes('manage_subjects')) return 'Can make changes'
  return 'Read only'
}

// Sidebar lists the pages the administrator may open, by group, with the
// width switch, the appearance switch and the signed-in administrator.
export function Sidebar(props: {
  session: SessionInfo
  can: (permission: Permission) => boolean
  current: View
  facts: Status | undefined
  menuOpen: boolean
  setMenuOpen: Dispatch<SetStateAction<boolean>>
  wide: boolean
  setWide: (next: boolean) => void
  signOut: () => void
}) {
  const { session, can, current, facts, menuOpen, setMenuOpen, wide, setWide, signOut } = props
  // closedGroups are the sidebar groups the administrator has closed.
  const [closedGroups, setClosedGroups] = useState<Set<string>>(() => new Set())
  return (
    <aside className="sidebar" data-open={menuOpen}>
      <div className="sidebar-head">
        <Brand />
        <button
          type="button"
          className="btn menu-toggle"
          aria-expanded={menuOpen}
          aria-controls="sidebar-nav sidebar-who"
          onClick={() => setMenuOpen((o) => !o)}
        >
          Menu
        </button>
      </div>
      <nav className="sidebar-nav" id="sidebar-nav" aria-label="Administration">
        {navigation.map((group) => {
          const items = group.items.filter((item) => can(item.needs))
          if (items.length === 0) return null
          const open = !closedGroups.has(group.label)
          const listId = `nav-${group.label.toLowerCase()}`
          return (
            <div className="nav-group" key={group.label}>
              <button
                type="button"
                className="nav-group-label"
                aria-expanded={open}
                aria-controls={listId}
                onClick={() =>
                  setClosedGroups((previous) => {
                    const next = new Set(previous)
                    if (next.has(group.label)) next.delete(group.label)
                    else next.add(group.label)
                    return next
                  })
                }
              >
                {group.label}
                {open ? <CaretDown size={12} aria-hidden="true" /> : <CaretRight size={12} aria-hidden="true" />}
              </button>
              <ul id={listId} hidden={!open}>
                {items.map((item) => {
                  const label = viewTitles[item.id]
                  return (
                    <li key={item.id}>
                      <a href={`#/${item.id}`} aria-current={current === item.id ? 'page' : undefined} data-tip={label}>
                        <Icon name={item.icon} />
                        <span className="nav-label">{label}</span>
                        {item.id === 'changes' && facts?.provisional !== undefined ? <span className="nav-flag tone-pending">On Trial</span> : null}
                        {item.id === 'temporary-rules' && facts?.overrides && facts.overrides.length > 0 ? (
                          <span className="nav-count" aria-label={`${facts.overrides.length} active`}>
                            {facts.overrides.length}
                          </span>
                        ) : null}
                      </a>
                    </li>
                  )
                })}
              </ul>
            </div>
          )
        })}
      </nav>
      <div className="who" id="sidebar-who">
        <button
          type="button"
          className="sidebar-toggle"
          data-tip={wide ? 'Collapse Sidebar' : 'Expand Sidebar'}
          onClick={() => {
            const next = !wide
            saveSidebar(next)
            setWide(next)
          }}
        >
          <SidebarSimple size={20} aria-hidden="true" />
          <span className="nav-label">{wide ? 'Collapse Sidebar' : 'Expand Sidebar'}</span>
        </button>
        <ThemeSwitch />
        <div className="who-row">
          <span className="who-avatar" aria-hidden="true">
            {session.name.slice(0, 1).toUpperCase()}
          </span>
          <p className="who-text">
            <span className="who-name">
              <span className="visually-hidden">Signed in as </span>
              {session.name}
            </span>
            <span className="who-role">{accessWord(session.permissions)}</span>
          </p>
          <button type="button" className="icon-button" onClick={signOut} aria-label="Sign Out" data-tip="Sign out">
            <SignOut size={18} aria-hidden="true" />
          </button>
        </div>
      </div>
    </aside>
  )
}
