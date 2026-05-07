import { TransportChannelId } from "../../api_bindings.js"
import { Logger } from "../log.js"
import { StatValue } from "../stats.js"
import { allVideoCodecs, VideoCodecSupport } from "../video.js"
import {
    DataTransportChannel,
    Transport,
    TransportAudioSetup,
    TransportChannel,
    TransportChannelIdKey,
    TransportChannelIdValue,
    TransportShutdown,
    TransportVideoSetup,
} from "./index.js"

/**
 * Create a WebTransportTransport connected to `url` using `certHashBytes` for
 * serverCertificateHashes verification.
 *
 * Wire framing: every message on the bidirectional QUIC stream is prefixed with
 * a 4-byte big-endian payload length, followed by the payload.  The payload
 * itself starts with a 1-byte channel ID, matching the WebSocket transport
 * convention so the same server-side serialisation code can be reused.
 */
export async function createWebTransportTransport(
    url: string,
    certHashBytes: number[],
    logger: Logger | null,
): Promise<WebTransportTransport> {
    // Must be exactly 32 bytes; never pass a pooled/over-sized ArrayBuffer to the browser API.
    const hashBytes = Uint8Array.from(certHashBytes)
    const wt = new WebTransport(url, {
        serverCertificateHashes: [
            { algorithm: "sha-256", value: hashBytes.buffer.slice(0, hashBytes.byteLength) },
        ],
    })

    await wt.ready

    const stream = await wt.createBidirectionalStream()
    const writer = stream.writable.getWriter()
    const reader = stream.readable.getReader()

    const transport = new WebTransportTransport(wt, writer, logger)

    startReadLoop(reader, transport).catch((err) => {
        logger?.debug(`[WT]: read loop error: ${err}`)
        if (transport.onclose) {
            transport.onclose("failed")
        }
    })

    return transport
}

async function startReadLoop(
    reader: ReadableStreamDefaultReader<Uint8Array>,
    transport: WebTransportTransport,
): Promise<void> {
    let buf = new Uint8Array(0)

    while (true) {
        const { value, done } = await reader.read()
        if (done) break

        // Append incoming chunk to the accumulation buffer.
        const merged = new Uint8Array(buf.length + value.length)
        merged.set(buf)
        merged.set(value, buf.length)
        buf = merged

        // Consume complete length-prefixed frames.
        while (buf.length >= 4) {
            const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
            const msgLen = view.getUint32(0, false)

            if (buf.length < 4 + msgLen) break

            const frame = buf.subarray(4, 4 + msgLen)
            const channelId = frame[0]
            // Slice to get a fresh ArrayBuffer that is not a view into `buf`.
            const payload = frame.slice(1).buffer

            transport.deliverInboundData(channelId, payload)

            buf = buf.slice(4 + msgLen)
        }
    }
}

export class WebTransportTransport implements Transport {
    readonly implementationName: string = "web_transport"

    private logger: Logger | null = null
    private wt: WebTransport
    private writer: WritableStreamDefaultWriter<Uint8Array>
    private channels: Array<WebTransportDataChannel> = []
    private _closed = false

    constructor(
        wt: WebTransport,
        writer: WritableStreamDefaultWriter<Uint8Array>,
        logger: Logger | null,
    ) {
        this.wt = wt
        this.writer = writer
        this.logger = logger

        for (const keyRaw in TransportChannelId) {
            const key = keyRaw as TransportChannelIdKey
            const id = TransportChannelId[key]
            this.channels[id] = new WebTransportDataChannel(id, this.writer)
        }

        wt.closed
            .then(() => {
                this.logger?.debug("[WT]: connection closed gracefully")
                if (this.onclose) this.onclose("disconnect")
            })
            .catch(() => {
                this.logger?.debug("[WT]: connection closed with error")
                if (this.onclose) this.onclose("failed")
            })
    }

    /** Deliver an inbound framed payload to the appropriate channel. */
    deliverInboundData(channelId: number, data: ArrayBuffer): void {
        const channel = this.channels[channelId]
        if (channel) {
            channel.deliverData(data)
        }
    }

    getChannel(id: TransportChannelIdValue): TransportChannel {
        return this.channels[id]
    }

    async setupHostVideo(setup: TransportVideoSetup): Promise<VideoCodecSupport> {
        if (setup.type.indexOf("data") === -1) {
            this.logger?.debug("[WT]: Cannot use WebTransport: no supported video pipeline")
            throw new Error("Cannot use WebTransport: no supported video pipeline")
        }
        return allVideoCodecs()
    }

    async setupHostAudio(setup: TransportAudioSetup): Promise<void> {
        if (setup.type.indexOf("data") === -1) {
            this.logger?.debug("[WT]: Cannot use WebTransport: no supported audio pipeline")
            throw new Error("Cannot use WebTransport: no supported audio pipeline")
        }
    }

    onclose: ((shutdown: TransportShutdown) => void) | null = null

    async close(): Promise<void> {
        if (!this._closed) {
            this._closed = true
            try {
                this.wt.close()
            } catch {
                // ignore errors during close
            }
        }
    }

    async getStats(): Promise<Record<string, StatValue>> {
        return {}
    }
}

class WebTransportDataChannel implements DataTransportChannel {
    readonly type: "data" = "data"
    readonly canReceive: boolean = true
    readonly canSend: boolean = true

    private id: TransportChannelIdValue
    private writer: WritableStreamDefaultWriter<Uint8Array>
    private receiveListeners: Array<(data: ArrayBuffer) => void> = []

    constructor(id: TransportChannelIdValue, writer: WritableStreamDefaultWriter<Uint8Array>) {
        this.id = id
        this.writer = writer
    }

    addReceiveListener(listener: (data: ArrayBuffer) => void): void {
        this.receiveListeners.push(listener)
    }

    removeReceiveListener(listener: (data: ArrayBuffer) => void): void {
        const index = this.receiveListeners.indexOf(listener)
        if (index !== -1) {
            this.receiveListeners.splice(index, 1)
        }
    }

    /** Called by the transport's read loop to dispatch inbound data. */
    deliverData(data: ArrayBuffer): void {
        for (const listener of this.receiveListeners) {
            listener(data)
        }
    }

    /**
     * Send `message` to the server.
     *
     * Frame layout: [u32 BE total_payload_len] [u8 channel_id] [payload...]
     */
    send(message: ArrayBuffer): void {
        const payloadLen = 1 + message.byteLength
        const frame = new Uint8Array(4 + payloadLen)
        const view = new DataView(frame.buffer)
        view.setUint32(0, payloadLen, false)
        frame[4] = this.id
        frame.set(new Uint8Array(message), 5)
        this.writer.write(frame)
    }

    estimatedBufferedBytes(): number | null {
        return null
    }

    close(): void {
        // No-op: the writer is owned by WebTransportTransport.
    }
}
