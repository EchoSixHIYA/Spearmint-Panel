import { uiText } from './i18n'
// A reliable, ordered DTLS data channel. Keep the same local MessagePort for
// status, merge and export messages, even when a 256 KiB export needs many frames.
const maxMessage = 1024 * 1024
const frame = 16 * 1024
const label = 'spearmint-graft-v1'

export class GraftChannel {
  private pc: RTCPeerConnection
  private wire: RTCDataChannel
  private ports = new MessageChannel()
  private closed = false
  private opened = false
  private timer?: ReturnType<typeof setTimeout>
  private incoming: Uint8Array[] = []
  private received = 0

  constructor(open: (port: MessagePort) => void, private fail: (reason: string) => void) {
    // A negotiated channel avoids accepting arbitrary additional channels.
    this.pc = new RTCPeerConnection({ iceServers: [] })
    const wire = this.wire = this.pc.createDataChannel(label, { negotiated: true, id: 0, ordered: true })
    wire.binaryType = 'arraybuffer'
    wire.onopen = () => {
      if (this.closed) return
      this.opened = true
      clearTimeout(this.timer)
      open(this.ports.port1)
    }
    wire.onmessage = e => {
      try { this.read(e.data) } catch { this.end(uiText("对方发送的连接数据不完整。")) }
    }
    wire.onclose = wire.onerror = () => this.end(uiText("对方已断开连接。"))
    this.pc.onconnectionstatechange = () => {
      if (this.pc.connectionState === 'failed') this.end(uiText("浏览器之间无法直连。请在同一台电脑或同一局域网打开两侧面板后重试。"))
    }
    this.ports.port2.onmessage = e => {
      if (this.closed) return
      try { this.write(e.data) } catch { this.end(uiText("发送失败，请重新连接。")) }
    }
  }
  private end(reason: string) {
    if (this.closed) return
    this.close()
    this.fail(reason)
  }
  close() {
    if (this.closed) return
    this.closed = true
    clearTimeout(this.timer)
    this.ports.port1.close()
    this.ports.port2.close()
    this.wire.close()
    this.pc.close()
  }
  private write(value: unknown) {
    const bytes = new TextEncoder().encode(JSON.stringify(value))
    if (bytes.length > maxMessage || this.wire.bufferedAmount > maxMessage * 2) throw Error()
    for (let i = 0; i < bytes.length; i += frame) {
      const block = bytes.subarray(i, i + frame)
      const packet = new Uint8Array(1 + block.length)
      packet[0] = Number(i + frame >= bytes.length)
      packet.set(block, 1)
      this.wire.send(packet)
    }
  }
  private read(data: unknown) {
    if (!(data instanceof ArrayBuffer) || data.byteLength < 2 || data.byteLength > frame + 1) throw Error()
    const last = new Uint8Array(data)[0]
    const part = new Uint8Array(data, 1)
    this.received += part.length
    if (last > 1 || (!last && part.length !== frame) || this.received > maxMessage) throw Error()
    this.incoming.push(part)
    if (!last) return
    const bytes = new Uint8Array(this.received)
    this.incoming.forEach((part, i) => bytes.set(part, i * frame))
    this.incoming = []
    this.received = 0
    this.ports.port2.postMessage(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)))
  }
  private waiting() {
    if (!this.opened && !this.closed)
      this.timer = setTimeout(() => this.end(uiText("直连超时。请在同一台电脑或同一局域网打开两侧面板后重试。")), 25000)
  }
  async describe(offer?: string) {
    const pc = this.pc
    if (offer) await pc.setRemoteDescription({ type: 'offer', sdp: offer })
    await pc.setLocalDescription(offer ? await pc.createAnswer() : await pc.createOffer())
    // Exchange a complete description, including candidates, without a signalling server.
    for (let n = 0; !this.closed && pc.iceGatheringState !== 'complete' && n < 50; n++)
      await new Promise(resolve => setTimeout(resolve, 100))
    const sdp = pc.localDescription?.sdp
    if (this.closed || !sdp?.includes('a=candidate:')) throw Error(uiText("浏览器没有提供可用的直连地址。请检查 WebRTC 设置。"))
    return sdp
  }
  async complete(answer: string) {
    await this.pc.setRemoteDescription({ type: 'answer', sdp: answer })
    this.waiting()
  }
}
