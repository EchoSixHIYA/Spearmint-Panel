import { useId, useLayoutEffect, useRef, useState, type KeyboardEvent } from 'react'
import { uiText } from './i18n'
import { matchesChoice, type Candidate } from './service-choices'
import { Icon } from './ui'

type PickerProps = {
  label: string; placeholder: string; search: string; empty: string
  options: (Candidate & { detail?: string })[]; value: string; onSelect: (value: string) => void
  disabled?: boolean; loading?: boolean; icon?: string
}

export function SearchPicker({ label, placeholder, search, empty, icon, options, value, onSelect, disabled, loading }: PickerProps) {
  const id = useId()
  const root = useRef<HTMLDivElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  const popup = useRef<HTMLDivElement>(null)
  const input = useRef<HTMLInputElement>(null)
  const list = useRef<HTMLDivElement>(null)
  const [expanded, setExpanded] = useState(false)
  const [query, setQuery] = useState('')
  const [cursor, setCursor] = useState(0)
  const current = options.find(option => option.target === value)
  const visible = query ? options.filter(option => matchesChoice(option, query)) : options
  const active = Math.min(cursor, visible.length - 1)
  const open = expanded && !disabled

  function show() {
    setCursor(current ? options.indexOf(current) : 0)
    setQuery('')
    setExpanded(true)
  }

  function close() {
    setExpanded(false)
    trigger.current?.focus({ preventScroll: true })
  }

  function choose(target: string) {
    close()
    if (target !== value) onSelect(target)
  }

  useLayoutEffect(() => {
    if (!open) return
    const panel = popup.current!
    const anchor = trigger.current!
    // The top layer keeps the menu out of clipping panels and inside modal dialogs.
    panel.showPopover?.()
    function position() {
      const rect = anchor.getBoundingClientRect()
      const viewport = window.visualViewport
      const top = viewport?.offsetTop ?? 0
      const bottom = top + (viewport?.height ?? window.innerHeight)
      const below = bottom - rect.bottom - 14
      const above = rect.top - top - 14
      const up = below < 290 && above > below
      const width = Math.min(Math.max(rect.width, 264), window.innerWidth - 20)
      panel.style.width = width + 'px'
      panel.style.left = Math.max(10, Math.min(rect.left, window.innerWidth - width - 10)) + 'px'
      panel.style.maxHeight = Math.max(120, Math.min(358, up ? above : below)) + 'px'
      panel.style.top = up ? 'auto' : rect.bottom + 6 + 'px'
      panel.style.bottom = up ? window.innerHeight - rect.top + 6 + 'px' : 'auto'
    }
    function outside(event: Event) {
      if (!root.current?.contains(event.target as Node)) setExpanded(false)
    }
    position()
    input.current?.focus({ preventScroll: true })
    document.addEventListener('pointerdown', outside, true)
    document.addEventListener('focusin', outside, true)
    window.addEventListener('scroll', position, true)
    window.addEventListener('resize', position)
    window.visualViewport?.addEventListener('resize', position)
    return () => {
      document.removeEventListener('pointerdown', outside, true)
      document.removeEventListener('focusin', outside, true)
      window.removeEventListener('scroll', position, true)
      window.removeEventListener('resize', position)
      window.visualViewport?.removeEventListener('resize', position)
      panel.hidePopover?.()
    }
  }, [open])

  useLayoutEffect(() => {
    if (open) list.current?.children[active]?.scrollIntoView({ block: 'nearest' })
  }, [open, active, query])

  function keyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.nativeEvent.isComposing) return
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      setCursor(Math.max(0, Math.min(visible.length - 1, active + (event.key === 'ArrowDown' ? 1 : -1))))
    } else if (event.key === 'Enter') {
      if (visible[active]) choose(visible[active].target)
    } else if (event.key === 'Escape') close()
    else return
    event.preventDefault()
    event.stopPropagation()
  }

  return <div ref={root} className="field-label search-picker">
    <label htmlFor={id}>{icon && <Icon name={icon} size={15} />}{label}</label>
    <button ref={trigger} id={id} className="input search-picker-trigger" type="button" disabled={disabled}
      aria-haspopup="listbox" aria-expanded={open} aria-controls={open ? id + '-list' : undefined}
      onClick={() => open ? close() : show()} onKeyDown={event => {
        if (event.key === 'ArrowDown' || event.key === 'ArrowUp') { event.preventDefault(); show() }
      }}>
      <span className={current ? '' : 'muted'}>{current?.name ?? placeholder}</span>
      {loading && <small>{uiText("正在读取…")}</small>}<Icon name="chevron-down" size={16} />
    </button>
    {open && <div className="search-picker-menu" ref={popup} popover="manual">
      <div className="search-picker-filter">
        <Icon name="search" size={16} />
        <input ref={input} role="combobox" aria-label={search} aria-controls={id + '-list'} aria-expanded="true"
          aria-autocomplete="list" aria-activedescendant={active >= 0 ? id + '-' + active : undefined}
          autoComplete="off" spellCheck={false} placeholder={search} value={query} onKeyDown={keyDown}
          onChange={event => { setQuery(event.target.value); setCursor(0) }} />
        {query && <button type="button" className="icon-button" aria-label={uiText("清除搜索")}
          onClick={() => { setQuery(''); setCursor(0); input.current?.focus() }}><Icon name="x" size={14} /></button>}
        <small aria-live="polite">{query ? visible.length + ' / ' : ''}{options.length}{loading ? '…' : ''}</small>
      </div>
      <div ref={list} role="listbox" id={id + '-list'} aria-label={label} aria-busy={loading}>
        {visible.map((item, index) => <div id={id + '-' + index} key={item.target} role="option"
          aria-selected={item.target === value} className={active === index ? 'is-current' : ''}
          onMouseDown={event => event.preventDefault()} onClick={() => choose(item.target)}>
          <span>{item.name}{item.detail && <small>{item.detail}</small>}</span>
          {item.target === value && <Icon name="check" size={16} />}
        </div>)}
      </div>
      {!visible.length && <div className="search-picker-empty" role="status">{loading ? uiText("正在读取…") : empty}</div>}
    </div>}
  </div>
}
