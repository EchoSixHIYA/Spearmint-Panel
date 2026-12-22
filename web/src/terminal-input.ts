// Let the browser deliver the paste event instead of sending Ctrl+V to the PTY.
export function isPasteKey(event: Pick<KeyboardEvent, 'key' | 'ctrlKey' | 'metaKey' | 'shiftKey' | 'altKey'>) {
  return !event.altKey && (((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'v')
    || (event.shiftKey && !event.metaKey && !event.ctrlKey && event.key === 'Insert'))
}

export function pasteText(text: string) {
  // Do not auto-submit a command copied with a trailing newline or allow a
  // clipboard escape to terminate xterm's bracketed paste prematurely.
  return text.replace(/\r\n?/g, '\n').replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, '').replace(/\n+$/, '')
}

export function capturePaste(event: ClipboardEvent, deliver: (text: string) => void) {
  if (!event.clipboardData) return
  event.preventDefault()
  event.stopPropagation()
  const text = event.clipboardData.getData('text/plain')
  if (text) deliver(text)
}

// Bound the scan to one RPC. Never split a surrogate pair across PTY writes.
export function inputChunk(text: string) {
  let size = 0, end = 0
  for (const ch of text) {
    const n = ch.codePointAt(0)!
    size += n < 128 ? 1 : n < 2048 ? 2 : n < 65536 ? 3 : 4
    if (size > 4096) break
    end += ch.length
  }
  return text.slice(0, end)
}
