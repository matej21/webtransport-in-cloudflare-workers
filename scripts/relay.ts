// Local UDP-to-WebSocket relay: lets Chrome reach the deployed Worker's QUIC engine without Spectrum.
// Chrome -> UDP 127.0.0.1:<port> -> one WebSocket per client address -> Worker /relay.
// Each UDP payload is one binary WebSocket message, both ways. A flow closes 30 s after its last
// inbound packet, like the platform's UDP flow idle timeout.
// Also serves the test page on --http-port so Chrome loads it from localhost (no private network
// access prompt when it then connects to 127.0.0.1).
// Usage: RELAY_TOKEN=... node scripts/relay.ts --worker https://<worker-host> [--port 4433] [--loss-port 4434]
import dgram from "node:dgram";
import http from "node:http";
import { parseArgs } from "node:util";
import WebSocket from "ws";

const { values } = parseArgs({
	options: {
		worker: { type: "string" },
		port: { type: "string", default: "4433" },
		"loss-port": { type: "string", default: "4434" },
		"http-port": { type: "string", default: "5492" },
		"idle-ms": { type: "string", default: "30000" },
	},
});

const token = process.env.RELAY_TOKEN;
if (values.worker === undefined || !token) {
	console.error("usage: RELAY_TOKEN=... node scripts/relay.ts --worker https://<worker-host>");
	process.exit(2);
}
const worker = new URL(values.worker);
const idleMs = Number(values["idle-ms"]);

function relayUrl(loss: boolean): string {
	const u = new URL("/relay", worker);
	u.protocol = u.protocol === "http:" ? "ws:" : "wss:";
	if (loss) u.searchParams.set("loss", "1");
	return u.toString();
}

interface Flow {
	id: number;
	ws: WebSocket;
	pending: Buffer[];
	idle: NodeJS.Timeout;
	up: number;
	down: number;
	openedAt: number;
}

let nextFlowId = 1;

function listen(port: number, loss: boolean): Promise<void> {
	const flows = new Map<string, Flow>();
	const socket = dgram.createSocket("udp4");

	function closeFlow(key: string, why: string): void {
		const flow = flows.get(key);
		if (!flow) return;
		flows.delete(key);
		clearTimeout(flow.idle);
		console.log(`flow ${flow.id} closing (${why}) up=${flow.up} down=${flow.down}`);
		flow.ws.close(1000, why);
	}

	function openFlow(key: string, rport: number, raddr: string): Flow {
		const ws = new WebSocket(relayUrl(loss), { headers: { authorization: `Bearer ${token}` } });
		const flow: Flow = { id: nextFlowId++, ws, pending: [], idle: setTimeout(() => closeFlow(key, "idle"), idleMs), up: 0, down: 0, openedAt: Date.now() };
		flows.set(key, flow);
		console.log(`flow ${flow.id} open ${key} port=${port}${loss ? " loss" : ""}`);
		ws.on("open", () => {
			console.log(`flow ${flow.id} ws open after ${Date.now() - flow.openedAt} ms`);
			for (const p of flow.pending) ws.send(p);
			flow.pending = [];
		});
		ws.on("message", (data, isBinary) => {
			if (!isBinary || Array.isArray(data)) return;
			flow.down++;
			socket.send(data instanceof ArrayBuffer ? new Uint8Array(data) : data, rport, raddr);
		});
		ws.on("unexpected-response", (_req, res) => console.log(`flow ${flow.id} ws rejected status=${res.statusCode}`));
		ws.on("error", (err) => console.log(`flow ${flow.id} ws error ${err.message}`));
		ws.on("close", (code, reason) => {
			console.log(`flow ${flow.id} ws closed code=${code} reason=${reason.toString()} up=${flow.up} down=${flow.down} ms=${Date.now() - flow.openedAt}`);
			if (flows.get(key) === flow) {
				clearTimeout(flow.idle);
				flows.delete(key);
			}
		});
		return flow;
	}

	socket.on("message", (msg, rinfo) => {
		const key = `${rinfo.address}:${rinfo.port}`;
		const flow = flows.get(key) ?? openFlow(key, rinfo.port, rinfo.address);
		flow.up++;
		clearTimeout(flow.idle);
		flow.idle = setTimeout(() => closeFlow(key, "idle"), idleMs);
		if (flow.ws.readyState === WebSocket.OPEN) flow.ws.send(msg);
		else flow.pending.push(msg);
	});
	return new Promise((resolve) => socket.bind(port, "127.0.0.1", resolve));
}

await listen(Number(values.port), false);
await listen(Number(values["loss-port"]), true);

http
	.createServer(async (req, res) => {
		const path = new URL(req.url ?? "/", "http://localhost").pathname;
		if (path !== "/" && path !== "/cert-hash") {
			res.writeHead(404).end("not found");
			return;
		}
		try {
			const upstream = await fetch(new URL(path, worker));
			res.writeHead(upstream.status, { "content-type": upstream.headers.get("content-type") ?? "text/plain" });
			res.end(Buffer.from(await upstream.arrayBuffer()));
		} catch (err) {
			res.writeHead(502).end(String(err));
		}
	})
	.listen(Number(values["http-port"]), "127.0.0.1");
console.log(`relay ready udp 127.0.0.1:${values.port} (+ loss ${values["loss-port"]}) http 127.0.0.1:${values["http-port"]} -> ${worker.origin}`);
