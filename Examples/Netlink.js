// SPDX-License-Identifier: MIT

const NETLINK_V2_SUBPROTOCOL = "netlink-v2";
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

class BinaryWriter {
    constructor() {
        this.bytes = [];
    }

    writeByte(value) {
        this.bytes.push(value & 0xFF);
    }

    writeBytes(bytes) {
        for (const value of bytes) this.bytes.push(value);
    }

    write7BitInt(value) {
        if (value < 0) throw new Error("Negative length");
        do {
            let b = value & 0x7F;
            value = Math.floor(value / 128);
            if (value > 0) b |= 0x80;
            this.bytes.push(b);
        } while (value > 0);
    }

    writeString(value) {
        const encoded = TEXT_ENCODER.encode(value ?? "");
        this.write7BitInt(encoded.length);
        this.writeBytes(encoded);
    }

    writeUInt64(value) {
        for (let shift = 56; shift >= 0; shift -= 8) {
            this.writeByte(Number((value >> BigInt(shift)) & 0xFFn));
        }
    }

    toUint8Array() {
        return new Uint8Array(this.bytes);
    }
}

class BinaryReader {
    constructor(bytes) {
        this.bytes = bytes;
        this.offset = 0;
    }

    get remaining() {
        return this.bytes.length - this.offset;
    }

    readByte() {
        if (this.offset >= this.bytes.length) throw new Error("Unexpected end of message");
        return this.bytes[this.offset++];
    }

    readBytes(count) {
        if (count < 0 || this.offset + count > this.bytes.length) {
            throw new Error("Unexpected end of message");
        }
        const result = this.bytes.slice(this.offset, this.offset + count);
        this.offset += count;
        return result;
    }

    read7BitInt() {
        let result = 0;
        let shift = 0;
        while (true) {
            const b = this.readByte();
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) === 0) return result;
            shift += 7;
            if (shift > 35) throw new Error("Invalid 7-bit integer");
        }
    }

    readString() {
        const length = this.read7BitInt();
        return TEXT_DECODER.decode(this.readBytes(length));
    }

    readUInt64() {
        let value = 0n;
        for (let i = 0; i < 8; i++) {
            value = (value << 8n) | BigInt(this.readByte());
        }
        return value;
    }
}

function encodeNetMessage(message) {
    const writer = new BinaryWriter();
    const headers = message.headers ?? {};
    const entries = Object.entries(headers);
    writer.write7BitInt(entries.length);
    for (const [key, value] of entries) {
        writer.writeString(key);
        writer.writeString(String(value));
    }

    const data = toBytes(message.data);
    writer.write7BitInt(data.length);
    writer.writeBytes(data);

    const queryId = message.queryId ?? new Uint8Array(16);
    if (queryId.length !== 16) throw new Error("QueryId must be 16 bytes");
    writer.writeBytes(queryId);

    writer.writeByte(message.isQueryResponse ? 1 : 0);
    writer.writeByte(message.isValid === false ? 0 : 1);
    return writer.toUint8Array();
}

function decodeNetMessage(reader) {
    const headerCount = reader.read7BitInt();
    const headers = {};
    for (let i = 0; i < headerCount; i++) {
        const key = reader.readString();
        const value = reader.readString();
        headers[key] = value;
    }

    const dataLength = reader.read7BitInt();
    const data = reader.readBytes(dataLength);
    const queryId = reader.readBytes(16);
    const isQueryResponse = reader.readByte() !== 0;
    const isValid = reader.readByte() !== 0;
    return { headers, data, queryId, isQueryResponse, isValid };
}

function toBytes(data) {
    if (data === null || data === undefined) return new Uint8Array(0);
    if (data instanceof Uint8Array) return data;
    if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    if (data instanceof ArrayBuffer) return new Uint8Array(data);
    if (typeof data === "string") return TEXT_ENCODER.encode(data);
    throw new Error("Data must be a string, ArrayBuffer, or typed array");
}

function bytesToKey(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

function bytesToGuidString(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const hex = (value, length) => value.toString(16).padStart(length, "0");
    const part1 = hex(view.getUint32(0, true), 8);
    const part2 = hex(view.getUint16(4, true), 4);
    const part3 = hex(view.getUint16(6, true), 4);
    const part4 = hex(bytes[8], 2) + hex(bytes[9], 2);
    let part5 = "";
    for (let i = 10; i < 16; i++) part5 += hex(bytes[i], 2);
    return `${part1}-${part2}-${part3}-${part4}-${part5}`;
}

function generateQueryId() {
    const bytes = new Uint8Array(16);
    if (globalThis.crypto && globalThis.crypto.getRandomValues) {
        globalThis.crypto.getRandomValues(bytes);
    } else {
        for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    return bytes;
}

async function inflateRaw(bytes) {
    if (typeof DecompressionStream === "undefined") {
        throw new Error("Compressed messages require DecompressionStream support");
    }
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
    return new Uint8Array(await new Response(stream).arrayBuffer());
}

class NetlinkWebsocket {

    constructor(
        uri,
        onConnectionEstablished,
        onConnectionClosed,
        onCommand,
        onQuery,
        onError) {

        this.callbacks = {
            onConnectionEstablished,
            onConnectionClosed,
            onCommand,
            onQuery,
            onError
        };

        this.onopen = () => {
            if (onConnectionEstablished) onConnectionEstablished(this);
        };

        this.onmessage = async (evt) => {
            try {
                await this.#HandleMessage(evt.data);
            }
            catch (error) {
                if (this.callbacks.onError) this.callbacks.onError(this, error?.message ?? String(error));
            }
        };

        this.onclose = () => {
            if (this.handshakeReject) {
                const reject = this.handshakeReject;
                this.handshakeReject = undefined;
                this.handshakeResolve = undefined;
                clearTimeout(this.handshakeTimer);
                reject(new Error("Connection closed before V2 handshake completed"));
            }
            for (const pending of this.pendingQueries.values()) {
                pending.reject(new Error("Connection closed"));
            }
            this.pendingQueries.clear();
            if ((this.ws && this.ws.readyState != 0) && this.callbacks.onConnectionClosed) {
                this.callbacks.onConnectionClosed(this);
            }
        };

        this.pendingQueries = new Map();

        this.uri = uri;
        this.ws = undefined;
        this.linkId = undefined;
        this.linkIdBytes = undefined;
        this.handshakeComplete = false;
        this.sendSequence = 0n;
        this.receiveSequence = 0n;
        this.handshakeResolve = undefined;
        this.handshakeReject = undefined;
        this.handshakeTimer = undefined;
        //this.#Connect();
    }

    async Connect() {
        let ws = new WebSocket(this.uri, NETLINK_V2_SUBPROTOCOL);
        ws.binaryType = "arraybuffer";

        // Wait for connection or fail
        while (ws.readyState == 0) { // CONNECTING
            await new Promise(r => setTimeout(r, 10));
        }

        if (ws.readyState == 1) { // OPEN
            this.linkId = undefined;
            this.linkIdBytes = undefined;
            this.handshakeComplete = false;
            this.sendSequence = 0n;
            this.receiveSequence = 0n;
            this.pendingQueries = new Map();

            this.ws = ws;
            ws.onmessage = this.onmessage;
            ws.onclose = this.onclose;

            await new Promise((resolve, reject) => {
                this.handshakeResolve = resolve;
                this.handshakeReject = reject;
                this.handshakeTimer = setTimeout(() => {
                    if (!this.handshakeComplete) {
                        this.handshakeReject = undefined;
                        this.handshakeResolve = undefined;
                        reject(new Error("Timed out waiting for V2 handshake"));
                        ws.close();
                    }
                }, 10000);
            });

            this.onopen();
        }
        else { // CLOSING or CLOSED
            this.ws = undefined;
        }
    }

    async AutoConnect() {
        while (true) {
            if (!this.IsConnected()) {
                try {
                    await this.Connect();
                }
                catch (error) {
                    if (this.callbacks.onError) this.callbacks.onError(this, error?.message ?? String(error));
                }
                await new Promise(r => setTimeout(r, 4000)); // wait a few seconds before new connect attempt
            }
            else {
                await new Promise(r => setTimeout(r, 1000));
            }
        }
    }

    IsConnected() {
        return Boolean(this.ws && this.ws.readyState == 1 && this.handshakeComplete);
    }

    #SendV2(message) {
        if (!this.IsConnected()) throw new Error("Not connected");
        const base = encodeNetMessage(message);
        const packet = new Uint8Array(9 + base.length);
        packet[0] = 0x10; // V2, unencrypted, uncompressed
        const view = new DataView(packet.buffer);
        view.setBigUint64(1, this.sendSequence, false); // big-endian
        this.sendSequence++;
        packet.set(base, 9);
        this.ws.send(packet);
    }

    async #HandleMessage(raw) {
        let bytes;
        if (raw instanceof ArrayBuffer) {
            bytes = new Uint8Array(raw);
        }
        else if (ArrayBuffer.isView(raw)) {
            bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
        }
        else {
            throw new Error("Expected a binary WebSocket message");
        }

        // 1st packet is the link ID (16 raw bytes)
        if (!this.linkIdBytes) {
            if (bytes.length != 16) throw new Error("Invalid link ID");
            this.linkIdBytes = bytes.slice();
            this.linkId = bytesToGuidString(this.linkIdBytes);
            return;
        }

        if (!this.handshakeComplete) {
            const reader = new BinaryReader(bytes);
            const flags = reader.readByte();
            if (flags != 0) throw new Error("Invalid unencrypted V2 handshake frame");
            const message = decodeNetMessage(reader);
            if (message.isQueryResponse) throw new Error("Unexpected handshake response");
            if (message.headers.query !== "StartEncrypt" ||
                message.headers.protocolVersion !== "2" ||
                message.headers.v2Encryption !== "0") {
                throw new Error("Server does not support unencrypted V2");
            }

            const response = encodeNetMessage({
                headers: {
                    query: "StartEncrypt",
                    protocolVersion: "2",
                    v2Encryption: "0"
                },
                data: new Uint8Array(0),
                queryId: message.queryId,
                isQueryResponse: true,
                isValid: true
            });
            const frame = new Uint8Array(1 + response.length);
            frame[0] = 0; // legacy-encoded handshake response
            frame.set(response, 1);
            this.ws.send(frame);

            this.handshakeComplete = true;
            this.sendSequence = 0n;
            this.receiveSequence = 0n;
            clearTimeout(this.handshakeTimer);
            const resolve = this.handshakeResolve;
            this.handshakeResolve = undefined;
            this.handshakeReject = undefined;
            if (resolve) resolve();
            return;
        }

        const reader = new BinaryReader(bytes);
        const flags = reader.readByte();
        if ((flags & 0x10) == 0) throw new Error("Expected a V2 frame");
        if ((flags & 0x20) != 0) throw new Error("Encrypted V2 is not supported by this client");
        if ((flags & ~0x11) != 0) throw new Error("Invalid V2 frame flags");

        const sequence = reader.readUInt64();
        if (sequence !== this.receiveSequence) throw new Error("Unexpected V2 sequence");
        this.receiveSequence++;

        let payload = reader.readBytes(reader.remaining);
        if ((flags & 0x01) != 0) {
            payload = await inflateRaw(payload);
        }

        const message = decodeNetMessage(new BinaryReader(payload));
        await this.#Dispatch(message);
    }

    async #Dispatch(message) {
        const headers = message.headers;
        if ("response" in headers) {
            const key = bytesToKey(message.queryId);
            const pending = this.pendingQueries.get(key);
            if (pending) {
                this.pendingQueries.delete(key);
                pending.resolve(message);
            }
            return;
        }

        if ("command" in headers) {
            if (this.callbacks.onCommand) {
                this.callbacks.onCommand(this, headers.command, headers, message.data);
            }
            return;
        }

        if ("query" in headers) {
            let reply = "OK";
            if (this.callbacks.onQuery) {
                reply = await this.callbacks.onQuery(this, headers.query, headers, message.data);
            }
            this.#SendV2({
                headers: { response: reply ?? "" },
                data: new Uint8Array(0),
                queryId: message.queryId,
                isQueryResponse: true,
                isValid: true
            });
        }
    }

    SendCommand(command, data = null) {
        this.#SendV2({
            headers: { command: command },
            data: data,
            queryId: new Uint8Array(16),
            isQueryResponse: false,
            isValid: true
        });
    }

    async SendQuery(query, headers = null, data = null) {
        if (!this.IsConnected()) throw new Error("Not connected");

        let queryHeaders;
        if (!headers) {
            queryHeaders = {};
        }
        else if (headers instanceof Map) {
            queryHeaders = Object.fromEntries(headers);
        }
        else {
            queryHeaders = { ...headers };
        }
        queryHeaders.query = query;

        const queryId = generateQueryId();
        const key = bytesToKey(queryId);
        const responsePromise = new Promise((resolve, reject) => {
            this.pendingQueries.set(key, { resolve, reject });
        });

        this.#SendV2({
            headers: queryHeaders,
            data: data,
            queryId: queryId,
            isQueryResponse: false,
            isValid: true
        });

        const msg_packet = await responsePromise;
        return [msg_packet.headers.response, msg_packet.headers, msg_packet.data];
    }
}