// Datagram channels the QUIC engine runs over: an inbound UDP socket (Spectrum or local
// workerd) or a WebSocket carrying one UDP payload per binary message (relay test).

export interface DatagramChannel {
	readonly remote: string | undefined;
	/** Next datagram, or undefined once the flow has ended. At most one read is outstanding. */
	read(): Promise<Uint8Array | undefined>;
	write(bytes: Uint8Array): Promise<void>;
	close(): Promise<void>;
}

// The public docs (2026-12-16) say UDP chunks are Uint8Array; local workerd 1.20261210.x yields
// `Datagram { data }` and its writable accepts only `Datagram`. The writer mirrors the shape read.
declare class Datagram {
	constructor(data: Uint8Array);
	readonly data: Uint8Array;
}

type ChunkShape = "bytes" | "datagram";

function readChunk(chunk: unknown): { bytes: Uint8Array; shape: ChunkShape } {
	if (chunk instanceof Uint8Array) return { bytes: chunk, shape: "bytes" };
	if (chunk instanceof ArrayBuffer) return { bytes: new Uint8Array(chunk), shape: "bytes" };
	if (typeof chunk === "object" && chunk !== null && "data" in chunk && chunk.data instanceof Uint8Array) {
		return { bytes: chunk.data, shape: "datagram" };
	}
	throw new TypeError(`unexpected UDP chunk ${Object.prototype.toString.call(chunk)}`);
}

export async function udpChannel(socket: Socket): Promise<DatagramChannel> {
	const info = await socket.opened;
	const reader = socket.readable.getReader();
	const writer = socket.writable.getWriter();
	let shape: ChunkShape = "bytes";
	return {
		remote: info.remoteAddress,
		async read() {
			const r = await reader.read();
			if (r.done) return undefined;
			const { bytes, shape: s } = readChunk(r.value);
			shape = s;
			return bytes;
		},
		write: (bytes) => writer.write(shape === "datagram" ? new Datagram(bytes) : bytes),
		async close() {
			await reader.cancel().catch(() => {});
			reader.releaseLock();
			writer.releaseLock();
		},
	};
}

/** Inbound queue cap for the WebSocket channel; excess messages are dropped like UDP would. */
const WS_MAX_QUEUED = 1024;

export function webSocketChannel(ws: WebSocket, remote: string | undefined): DatagramChannel {
	const queue: Uint8Array[] = [];
	let waiter: ((v: Uint8Array | undefined) => void) | undefined;
	let ended = false;
	const deliver = (v: Uint8Array | undefined) => {
		if (waiter) {
			const w = waiter;
			waiter = undefined;
			w(v);
			return true;
		}
		return false;
	};
	ws.accept();
	// Recent compatibility dates deliver binary messages as Blob by default.
	ws.binaryType = "arraybuffer";
	ws.addEventListener("message", (ev) => {
		if (!(ev.data instanceof ArrayBuffer)) return;
		const bytes = new Uint8Array(ev.data);
		if (!deliver(bytes) && queue.length < WS_MAX_QUEUED) queue.push(bytes);
	});
	const end = () => {
		ended = true;
		deliver(undefined);
	};
	ws.addEventListener("close", end);
	ws.addEventListener("error", end);
	return {
		remote,
		read() {
			const next = queue.shift();
			if (next) return Promise.resolve(next);
			if (ended) return Promise.resolve(undefined);
			return new Promise((resolve) => {
				waiter = resolve;
			});
		},
		async write(bytes) {
			if (!ended) ws.send(bytes);
		},
		async close() {
			if (!ended) ws.close(1000, "flow done");
			end();
		},
	};
}
