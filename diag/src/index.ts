// Diagnostic UDP echo for the inbound UDP path. Kept separate from the WebTransport endpoint.
// Packet: [0xD1][cmd][seq u32 BE][payload...]; payload byte i = (seq * 31 + i) & 0xff.

import { udpChannel } from "../../src/udp.ts";

const MAGIC = 0xd1;
const CMD_ECHO = 0x45; // 'E': echo the packet unchanged
const CMD_TIMER = 0x54; // 'T': u32 delay at [6..10]; reply twice from a timer, no further input needed
const CMD_STATS = 0x53; // 'S': reply with what this flow received so far

interface Receipt {
	seq: number;
	len: number;
	ok: boolean;
	at: number;
}

interface FlowLog {
	id: number;
	remote: string | undefined;
	local: string | undefined;
	protocol: string | undefined;
	startedAt: number;
	endedAt: number | undefined;
	receipts: Receipt[];
	foreign: { len: number; firstByte: number; at: number }[];
	timerWrites: { seq: number; delayMs: number; firedAfterMs: number }[];
}

// Isolate-global; fine for local diagnostics, best-effort when deployed.
const flows: FlowLog[] = [];
let nextFlowId = 1;

function patternOk(pkt: Uint8Array, seq: number): boolean {
	for (let i = 6; i < pkt.length; i++) {
		if (pkt[i] !== ((seq * 31 + i) & 0xff)) return false;
	}
	return true;
}

function statsPayload(flow: FlowLog): Uint8Array {
	const byLen = new Map<number, { n: number; ok: number }>();
	for (const r of flow.receipts) {
		const e = byLen.get(r.len) ?? { n: 0, ok: 0 };
		e.n++;
		if (r.ok) e.ok++;
		byLen.set(r.len, e);
	}
	const parts = [...byLen.entries()].map(([len, e]) => `${len}:${e.n}:${e.ok}`);
	const text = `flow=${flow.id};remote=${flow.remote ?? "?"};recv=${flow.receipts.length};foreign=${flow.foreign.length};${parts.join(",")}`;
	return new TextEncoder().encode(text.slice(0, 1100));
}

export default {
	async fetch(request: Request): Promise<Response> {
		const url = new URL(request.url);
		if (url.pathname === "/log") return Response.json({ flows });
		if (url.pathname === "/reset" && request.method === "POST") {
			flows.length = 0;
			return new Response("ok");
		}
		return new Response("udp diag worker\n");
	},

	async connect(socket: Socket): Promise<void> {
		const info = await socket.opened;
		const flow: FlowLog = {
			id: nextFlowId++,
			remote: info.remoteAddress,
			local: info.localAddress,
			protocol: socket.protocol,
			startedAt: Date.now(),
			endedAt: undefined,
			receipts: [],
			foreign: [],
			timerWrites: [],
		};
		flows.push(flow);
		console.log(`flow ${flow.id} open remote=${flow.remote} local=${flow.local} protocol=${flow.protocol}`);

		const channel = await udpChannel(socket);
		const pendingTimers: Promise<void>[] = [];
		const send = (bytes: Uint8Array) => channel.write(bytes);
		try {
			for (let pkt = await channel.read(); pkt !== undefined; pkt = await channel.read()) {
				if (pkt.length < 6 || pkt[0] !== MAGIC) {
					flow.foreign.push({ len: pkt.length, firstByte: pkt[0] ?? -1, at: Date.now() });
					console.log(`flow ${flow.id} foreign len=${pkt.length} firstByte=0x${(pkt[0] ?? 0).toString(16)}`);
					continue;
				}
				const view = new DataView(pkt.buffer, pkt.byteOffset, pkt.byteLength);
				const cmd = pkt[1];
				const seq = view.getUint32(2);
				if (cmd === CMD_STATS) {
					await send(statsPayload(flow));
					continue;
				}
				const ok = cmd === CMD_ECHO ? patternOk(pkt, seq) : true;
				flow.receipts.push({ seq, len: pkt.length, ok, at: Date.now() });
				console.log(`flow ${flow.id} recv seq=${seq} len=${pkt.length} ok=${ok}`);
				if (cmd === CMD_ECHO) {
					await send(pkt);
				} else if (cmd === CMD_TIMER && pkt.length >= 10) {
					const delayMs = view.getUint32(6);
					const scheduledAt = Date.now();
					for (const k of [1, 2]) {
						pendingTimers.push(
							new Promise<void>((resolve) => {
								setTimeout(async () => {
									const reply = pkt.slice();
									reply[1] = 0x74; // 't'
									new DataView(reply.buffer).setUint32(2, seq * 10 + k);
									try {
										await send(reply);
										flow.timerWrites.push({ seq: seq * 10 + k, delayMs: delayMs * k, firedAfterMs: Date.now() - scheduledAt });
									} catch (err) {
										console.log(`flow ${flow.id} timer write failed: ${String(err)}`);
									}
									resolve();
								}, delayMs * k);
							}),
						);
					}
				}
			}
			await Promise.all(pendingTimers);
		} finally {
			flow.endedAt = Date.now();
			console.log(`flow ${flow.id} end recv=${flow.receipts.length} foreign=${flow.foreign.length} durationMs=${flow.endedAt - flow.startedAt}`);
			await channel.close();
		}
	},
};
