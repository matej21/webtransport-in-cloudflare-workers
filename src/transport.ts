// Reusable adapter: drives the WASM QUIC/HTTP/3 server over one datagram flow (inbound UDP or a
// relay WebSocket) and exposes WebTransport sessions, datagrams and streams without QUIC details.
import { initSync, selftest_handshake, WtServer, type WtEvent } from "../pkg/wtquic.js";
import wasmModule from "../pkg/wtquic_bg.wasm?module";
import type { DatagramChannel } from "./udp.ts";

let wasmReady = false;
function ensureWasm(): void {
	if (!wasmReady) {
		initSync({ module: wasmModule });
		wasmReady = true;
	}
}

/** In-memory QUIC+TLS handshake against the WASM server (no network); throws on failure. */
export function selfTestHandshake(certPem: string, keyPem: string, serverName: string): string {
	ensureWasm();
	return selftest_handshake(certPem, keyPem, serverName, Date.now());
}

/** Pause reading a stream once this many bytes wait in its JS write queue. */
const STREAM_QUEUE_HIGH = 512 * 1024;
const STREAM_QUEUE_LOW = 128 * 1024;
/** Hard cap for one stream's JS write queue; writes beyond it are rejected. */
const STREAM_QUEUE_MAX = 4 * 1024 * 1024;

export interface TransportConfig {
	certPem: string;
	keyPem: string;
	idleTimeoutMs?: number;
	/** QUIC packet size cap = UDP payload size. 1200 keeps datagrams unfragmented behind Spectrum. */
	maxUdpPayload?: number;
	/**
	 * Test hook: drop the first `count` outgoing UDP datagrams of at least `minBytes`. With
	 * minBytes 1000 this hits the padded datagram carrying the ServerHello, not an ACK-only Initial.
	 */
	dropOutgoing?: { count: number; minBytes: number };
	log?: (line: string) => void;
	/** Log direction, size and first byte of the first N UDP datagrams (diagnostics). */
	traceDatagrams?: number;
}

export interface WebTransportApp {
	/** Return false to reject the CONNECT with 404. */
	onSession(session: Session): boolean;
}

export interface FlowReport {
	remote: string | undefined;
	udpIn: number;
	udpOut: number;
	udpOutDropped: number;
	firstInboundBytes: number | undefined;
	maxInboundBytes: number;
	maxOutboundBytes: number;
	msToConnected: number | undefined;
	msToSession: number | undefined;
	lastStep: string;
	closeReason: string | undefined;
	stats: string;
	/** Driver loop iterations, and how many were woken by a timer or kick instead of a datagram. */
	loops: number;
	wakes: number;
	/** Wakes with no QUIC timeout due: app writes (kicks); a timer that fires early would also count. */
	idleWakes: number;
}

export class WtStream {
	/** Called with each chunk in order; `fin` marks the end of the peer's data. */
	onData: (data: Uint8Array, fin: boolean) => void = () => {};
	/** The peer reset its sending side (no more data will arrive). */
	onReset: (code: bigint) => void = () => {};
	/** The peer asked us to stop sending (queued and later writes are rejected). */
	onStop: (code: bigint) => void = () => {};
	private queue: { data: Uint8Array; resolve: () => void; reject: (err: Error) => void }[] = [];
	private queued = 0;
	private finishPending = false;
	private paused = false;
	/** @internal */ recvDone: boolean;
	/** @internal */ sendDone: boolean;

	constructor(
		readonly id: bigint,
		readonly bidi: boolean,
		private readonly driver: Driver,
	) {
		this.recvDone = false;
		// A peer-initiated unidirectional stream has no sending side here.
		this.sendDone = !bidi;
	}

	/** Resolves once all bytes are handed to QUIC; rejects if the send side is gone. Writes keep their order. */
	write(data: Uint8Array): Promise<void> {
		if (this.sendDone || this.finishPending) return Promise.reject(new Error(`stream ${this.id} is not writable`));
		if (this.queued + data.length > STREAM_QUEUE_MAX) return Promise.reject(new Error(`stream ${this.id} write queue full`));
		return new Promise((resolve, reject) => {
			this.queue.push({ data, resolve, reject });
			this.queued += data.length;
			this.pump();
		});
	}

	finish(): void {
		if (this.sendDone) return;
		this.finishPending = true;
		this.pump();
	}

	reset(code: number): void {
		if (this.sendDone) return;
		this.failWrites(new Error(`stream ${this.id} reset`));
		this.driver.server.stream_reset(this.id, code);
		this.markSendDone();
		this.driver.kick();
	}

	/** @internal */
	failWrites(err: Error): void {
		for (const w of this.queue) w.reject(err);
		this.queue = [];
		this.queued = 0;
		this.finishPending = false;
	}

	/** @internal */
	markSendDone(): void {
		this.sendDone = true;
		// Reading was paused only because our writes backed up; with no send side, resume it.
		if (this.paused) {
			this.paused = false;
			if (!this.recvDone) this.driver.server.stream_pause(this.id, false);
		}
		this.driver.forgetIfDone(this);
	}

	/** @internal */
	markRecvDone(): void {
		this.recvDone = true;
		this.driver.forgetIfDone(this);
	}

	/** @internal */
	pump(): void {
		if (this.sendDone) return;
		while (this.queue.length > 0) {
			const head = this.queue[0];
			const n = this.driver.server.stream_write(this.id, head.data);
			this.queued -= n;
			if (n < head.data.length) {
				head.data = head.data.subarray(n);
				break;
			}
			this.queue.shift();
			head.resolve();
		}
		if (this.queue.length === 0 && this.finishPending) {
			this.driver.server.stream_finish(this.id);
			this.finishPending = false;
			this.markSendDone();
		}
		const shouldPause = !this.sendDone && this.queued > STREAM_QUEUE_HIGH;
		if (shouldPause !== this.paused && (shouldPause || this.queued < STREAM_QUEUE_LOW)) {
			this.paused = shouldPause;
			if (!this.recvDone) this.driver.server.stream_pause(this.id, shouldPause);
		}
		this.driver.kick();
	}
}

export class Session {
	onDatagram: (data: Uint8Array) => void = () => {};
	onStream: (stream: WtStream) => void = () => {};
	/** Called once: on the peer's or our close, a reset CONNECT stream, or when the flow ends. */
	onClose: (code: number, reason: string) => void = () => {};

	constructor(
		readonly id: bigint,
		readonly url: string,
		readonly origin: string,
		private readonly driver: Driver,
	) {}

	/** Unreliable send; returns false when the datagram does not fit or the session is gone. */
	sendDatagram(data: Uint8Array): boolean {
		try {
			this.driver.server.send_datagram(this.id, data);
		} catch (err) {
			this.driver.log(`datagram not sent: ${String(err)}`);
			return false;
		}
		this.driver.kick();
		return true;
	}

	get maxDatagramSize(): number | undefined {
		return this.driver.server.max_datagram_payload();
	}

	openBidi(): WtStream {
		const id = this.driver.server.open_bi(this.id);
		const stream = new WtStream(id, true, this.driver);
		this.driver.streams.set(id, stream);
		this.driver.kick();
		return stream;
	}

	close(code = 0, reason = ""): void {
		if (!this.driver.sessions.has(this.id)) return;
		this.driver.server.close_session(this.id, code, reason);
		this.driver.kick();
	}
}

class Driver {
	readonly streams = new Map<bigint, WtStream>();
	readonly sessions = new Map<bigint, Session>();
	private wake: (() => void) | undefined;
	private kicked = false;

	constructor(
		readonly server: WtServer,
		readonly log: (line: string) => void,
	) {}

	/** Wakes the loop; a kick that arrives before the loop waits is remembered. */
	kick(): void {
		this.kicked = true;
		const wake = this.wake;
		this.wake = undefined;
		wake?.();
	}

	/** Resolves on the next kick, or at once if one arrived since `clearKick()`. */
	wakeSignal(): Promise<"wake"> {
		if (this.kicked) return Promise.resolve("wake");
		return new Promise((resolve) => {
			this.wake = () => resolve("wake");
		});
	}

	/** Called when the loop starts processing; kicks after this wake the next wait. */
	clearKick(): void {
		this.kicked = false;
		this.wake = undefined;
	}

	forgetIfDone(stream: WtStream): void {
		if (stream.recvDone && stream.sendDone) this.streams.delete(stream.id);
	}
}

export async function serveWebTransport(channel: DatagramChannel, config: TransportConfig, app: WebTransportApp): Promise<FlowReport> {
	ensureWasm();
	const log = config.log ?? (() => {});
	const startedAt = Date.now();
	// Monotonic flow clock. A fired timer advances it to its deadline: quinn deadlines are fractional
	// milliseconds and the Workers clock only moves on I/O, so without this a deadline under 1 ms away
	// re-arms a 0 ms timer and the loop spins until the clock catches up.
	let clockMs = startedAt;
	const now = () => {
		clockMs = Math.max(clockMs, Date.now());
		return clockMs;
	};
	const server = new WtServer(config.certPem, config.keyPem, channel.remote, startedAt, config.idleTimeoutMs ?? 30_000, config.maxUdpPayload ?? 1200);
	const driver = new Driver(server, log);
	const report: FlowReport = {
		remote: channel.remote,
		udpIn: 0,
		udpOut: 0,
		udpOutDropped: 0,
		firstInboundBytes: undefined,
		maxInboundBytes: 0,
		maxOutboundBytes: 0,
		msToConnected: undefined,
		msToSession: undefined,
		lastStep: "udp flow opened",
		closeReason: undefined,
		stats: "",
		loops: 0,
		wakes: 0,
		idleWakes: 0,
	};
	const step = (s: string) => {
		report.lastStep = s;
		log(s);
	};

	let toDrop = config.dropOutgoing?.count ?? 0;
	const dropMinBytes = config.dropOutgoing?.minBytes ?? 0;
	let everConnected = false;
	let timer: ReturnType<typeof setTimeout> | undefined;
	// Exactly one outstanding read; it survives loop iterations that a timer or kick wins.
	let pendingRead: Promise<{ tag: "read"; bytes: Uint8Array | undefined }> | undefined;

	const dispatch = (ev: WtEvent) => {
		switch (ev.kind) {
			case "log":
				step(ev.text);
				break;
			case "connected":
				everConnected = true;
				report.msToConnected = Date.now() - startedAt;
				step(`quic+tls handshake complete ${ev.text}`);
				break;
			case "peer-settings":
				log(`h3: peer SETTINGS ${ev.text}`);
				break;
			case "session-request": {
				const [url, originPart] = ev.text.split(" origin=");
				const session = new Session(ev.session, url, originPart ?? "", driver);
				step(`h3: CONNECT ${url}`);
				let accepted = false;
				try {
					accepted = app.onSession(session);
				} catch (err) {
					log(`onSession failed: ${String(err)}`);
				}
				if (accepted) {
					driver.sessions.set(ev.session, session);
					server.accept_session(ev.session);
					report.msToSession = Date.now() - startedAt;
				} else {
					server.reject_session(ev.session, 404);
				}
				break;
			}
			case "session-closed":
				log(`wt: session ${ev.session} closed code=${ev.code} reason=${ev.text}`);
				{
					const session = driver.sessions.get(ev.session);
					driver.sessions.delete(ev.session);
					try {
						session?.onClose(Number(ev.code), ev.text);
					} finally {
						// Chrome keeps the QUIC connection idle after the session closes; close it once
						// the close capsule and pending stream data are delivered. H3_NO_ERROR = 0x100.
						if (driver.sessions.size === 0) {
							step("quic: last session closed, closing connection after flush");
							server.close_when_flushed(now(), 0x100, "session closed");
						}
					}
				}
				break;
			case "datagram":
				driver.sessions.get(ev.session)?.onDatagram(ev.data);
				break;
			case "stream-opened": {
				const stream = new WtStream(ev.stream, ev.bidi, driver);
				driver.streams.set(ev.stream, stream);
				driver.sessions.get(ev.session)?.onStream(stream);
				break;
			}
			case "stream-data": {
				const stream = driver.streams.get(ev.stream);
				if (!stream) break;
				if (ev.fin) stream.markRecvDone();
				stream.onData(ev.data, ev.fin);
				break;
			}
			case "stream-writable":
				driver.streams.get(ev.stream)?.pump();
				break;
			case "stream-reset": {
				log(`wt: stream ${ev.stream} reset by peer code=${ev.code}`);
				const stream = driver.streams.get(ev.stream);
				if (!stream) break;
				stream.markRecvDone();
				stream.onReset(ev.code);
				break;
			}
			case "stream-stopped": {
				log(`wt: stream ${ev.stream} stopped by peer code=${ev.code}`);
				const stream = driver.streams.get(ev.stream);
				if (!stream || stream.sendDone) break;
				stream.failWrites(new Error(`stream ${ev.stream} stopped by peer (${ev.code})`));
				stream.markSendDone();
				stream.onStop(ev.code);
				break;
			}
			case "closed":
				report.closeReason = ev.text;
				step(`quic: connection closed: ${ev.text}`);
				break;
			default:
				log(`unknown event ${ev.kind}`);
		}
	};

	const drainEvents = () => {
		for (let ev = server.poll_event(); ev; ev = server.poll_event()) {
			try {
				dispatch(ev);
			} catch (err) {
				// One bad event or app callback must not end the flow for every session on it.
				log(`event ${ev.kind} failed: ${err instanceof Error ? err.message : String(err)}`);
			} finally {
				ev.free();
			}
		}
	};

	const flush = async () => {
		for (let pkt = server.poll_transmit(now()); pkt; pkt = server.poll_transmit(now())) {
			if (toDrop > 0 && pkt.length >= dropMinBytes) {
				toDrop--;
				report.udpOutDropped++;
				log(`test: dropped outgoing datagram #${report.udpOut + report.udpOutDropped} (${pkt.length} B)`);
				continue;
			}
			report.udpOut++;
			if (report.udpIn + report.udpOut <= (config.traceDatagrams ?? 0)) log(`trace +${Date.now() - startedAt}ms out ${pkt.length} B 0x${pkt[0].toString(16)}`);
			report.maxOutboundBytes = Math.max(report.maxOutboundBytes, pkt.length);
			await channel.write(pkt);
		}
		drainEvents();
	};

	try {
		for (;;) {
			drainEvents();
			await flush();
			if (everConnected && !server.has_connection()) break;
			report.loops++;

			pendingRead ??= channel.read().then((bytes) => ({ tag: "read" as const, bytes }));
			const deadline = server.poll_timeout();
			const wake = driver.wakeSignal();
			let timerFired = false;
			if (deadline !== undefined) {
				timer = setTimeout(() => {
					timerFired = true;
					driver.kick();
				}, Math.max(0, Math.ceil(deadline - now())));
			}
			const winner = await Promise.race([pendingRead, wake]);
			if (timerFired && deadline !== undefined) clockMs = Math.max(now(), deadline);
			driver.clearKick();
			clearTimeout(timer);
			timer = undefined;

			if (winner === "wake") report.wakes++;
			else {
				pendingRead = undefined;
				const bytes = winner.bytes;
				if (bytes === undefined) {
					step("flow ended by the runtime or relay (idle timeout or close)");
					break;
				}
				report.udpIn++;
				if (report.udpIn + report.udpOut <= (config.traceDatagrams ?? 0)) log(`trace +${Date.now() - startedAt}ms in ${bytes.length} B 0x${bytes[0].toString(16)}`);
				report.firstInboundBytes ??= bytes.length;
				report.maxInboundBytes = Math.max(report.maxInboundBytes, bytes.length);
				server.handle_datagram(now(), bytes);
			}
			const due = server.poll_timeout();
			if (due !== undefined && due <= now()) server.handle_timeout(clockMs);
			else if (winner === "wake") report.idleWakes++;
		}
	} finally {
		clearTimeout(timer);
		report.stats = server.stats();
		const ended = new Error("flow ended");
		for (const stream of driver.streams.values()) stream.failWrites(ended);
		const open = [...driver.sessions.values()];
		driver.streams.clear();
		driver.sessions.clear();
		server.free();
		for (const session of open) {
			try {
				session.onClose(0, "flow ended");
			} catch (err) {
				log(`onClose failed: ${String(err)}`);
			}
		}
		await channel.close();
	}
	return report;
}
