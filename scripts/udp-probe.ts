// UDP path probe for the diagnostic worker (diag/). Measures each direction separately:
// worker-side receipts come from the worker's own stats reply, client-side receipts from echoes.
// Usage: bun scripts/udp-probe.ts <host> <port> [--rounds 3] [--timer-ms 2000] [--json out.json]
import dgram from "node:dgram";
import { writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";

const { values, positionals } = parseArgs({
	allowPositionals: true,
	options: {
		rounds: { type: "string", default: "3" },
		"timer-ms": { type: "string", default: "2000" },
		json: { type: "string" },
		sizes: { type: "string", default: "64,1199,1200,1232,1250,1350,1400" },
	},
});
const host = positionals[0] ?? "127.0.0.1";
const port = Number(positionals[1] ?? 9000);
const rounds = Number(values.rounds);
const timerMs = Number(values["timer-ms"]);
const sizes = values.sizes.split(",").map(Number);

const MAGIC = 0xd1;

function packet(cmd: number, seq: number, size: number): Uint8Array {
	const p = new Uint8Array(size);
	p[0] = MAGIC;
	p[1] = cmd;
	new DataView(p.buffer).setUint32(2, seq);
	for (let i = 6; i < size; i++) p[i] = (seq * 31 + i) & 0xff;
	return p;
}

interface Sock {
	send(p: Uint8Array): Promise<void>;
	next(timeoutMs: number): Promise<Uint8Array | undefined>;
	localPort: number;
	close(): void;
}

async function open(): Promise<Sock> {
	const s = dgram.createSocket(host.includes(":") ? "udp6" : "udp4");
	const queue: Uint8Array[] = [];
	let waiter: ((p: Uint8Array | undefined) => void) | undefined;
	s.on("message", (msg) => {
		const p = new Uint8Array(msg);
		if (waiter) {
			const w = waiter;
			waiter = undefined;
			w(p);
		} else queue.push(p);
	});
	await new Promise<void>((r) => s.bind(0, r));
	return {
		localPort: s.address().port,
		send: (p) => new Promise((res, rej) => s.send(p, port, host, (e) => (e ? rej(e) : res()))),
		next: (timeoutMs) => {
			const q = queue.shift();
			if (q) return Promise.resolve(q);
			return new Promise((res) => {
				const t = setTimeout(() => {
					waiter = undefined;
					res(undefined);
				}, timeoutMs);
				waiter = (p) => {
					clearTimeout(t);
					res(p);
				};
			});
		},
		close: () => s.close(),
	};
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length !== b.length) return false;
	for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
	return true;
}

interface SizeResult {
	size: number;
	sent: number;
	echoedOk: number;
	echoedBad: number;
	lost: number;
	rttMs: number[];
}

async function sizeSweep(sock: Sock, seqBase: number) {
	const results: SizeResult[] = [];
	let seq = seqBase;
	for (const size of sizes) {
		const r: SizeResult = { size, sent: 0, echoedOk: 0, echoedBad: 0, lost: 0, rttMs: [] };
		for (let i = 0; i < rounds; i++) {
			const p = packet(0x45, seq++, size);
			const t0 = performance.now();
			await sock.send(p);
			r.sent++;
			const reply = await sock.next(1000);
			if (!reply) r.lost++;
			else if (equal(reply, p)) {
				r.echoedOk++;
				r.rttMs.push(performance.now() - t0);
			} else r.echoedBad++;
		}
		results.push(r);
	}
	await sock.send(packet(0x53, 0, 6));
	const stats = await sock.next(1000);
	return { results, workerStats: stats ? new TextDecoder().decode(stats) : "(no stats reply)" };
}

const report: Record<string, unknown> = { host, port, rounds, sizes, at: new Date().toISOString() };

// 1. Size sweep on one socket (one flow), repeated packets in one flow.
const a = await open();
report.flowA = { localPort: a.localPort, ...(await sizeSweep(a, 1000)) };

// 2. A second source port is a second flow.
const b = await open();
report.flowB = { localPort: b.localPort, ...(await sizeSweep(b, 5000)) };

// 3. Delayed write from a timer with no further incoming packet.
const t = packet(0x54, 77, 10);
new DataView(t.buffer).setUint32(6, timerMs);
const tSent = performance.now();
await a.send(t);
const timerReplies: { seq: number; afterMs: number }[] = [];
for (;;) {
	const p = await a.next(timerMs * 2 + 3000);
	if (!p) break;
	timerReplies.push({ seq: new DataView(p.buffer, p.byteOffset).getUint32(2), afterMs: Math.round(performance.now() - tSent) });
	if (timerReplies.length === 2) break;
}
report.timer = { requestedDelayMs: timerMs, replies: timerReplies };

a.close();
b.close();

const summarize = (f: { results: SizeResult[] }) =>
	f.results
		.map((r) => {
			const sorted = [...r.rttMs].sort((x, y) => x - y);
			const p50 = sorted.length ? sorted[Math.floor(sorted.length / 2)].toFixed(2) : "-";
			return `  ${String(r.size).padStart(5)} B  sent=${r.sent} echoOk=${r.echoedOk} bad=${r.echoedBad} lost=${r.lost} rttP50=${p50}ms`;
		})
		.join("\n");
console.log(`target ${host}:${port}, ${rounds} rounds per size`);
for (const k of ["flowA", "flowB"] as const) {
	const f = report[k] as { localPort: number; results: SizeResult[]; workerStats: string };
	console.log(`${k} (src port ${f.localPort})\n${summarize(f)}\n  worker saw: ${f.workerStats}`);
}
console.log(`timer: requested ${timerMs} ms, replies ${JSON.stringify(timerReplies)}`);
if (values.json) await writeFile(values.json, JSON.stringify(report, null, 2));
