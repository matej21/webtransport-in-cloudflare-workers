// Example app on top of the transport adapter: WebTransport echo over datagrams and streams.
import { testPage } from "./page.ts";
import { type FlowReport, type Session, selfTestHandshake, serveWebTransport } from "./transport.ts";
import { type DatagramChannel, udpChannel, webSocketChannel } from "./udp.ts";

interface Env {
	TLS_CERT_PEM: string;
	TLS_KEY_PEM: string;
	/** UDP port on which the first outgoing handshake datagram is dropped (loss test). */
	LOSS_TEST_PORT?: string;
	/** "1" exposes /flows (remote addresses of recent flows); set only for local dev. */
	EXPOSE_FLOWS?: string;
	/** Shared secret for /relay (UDP-over-WebSocket test path); the route is off when unset. */
	RELAY_TOKEN?: string;
}

// Isolate-global, for local diagnostics only.
const recentFlows: FlowReport[] = [];

async function certSha256(pem: string): Promise<string> {
	const b64 = pem.replace(/-----(BEGIN|END) CERTIFICATE-----/g, "").replace(/\s+/g, "");
	const der = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
	const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", der));
	return btoa(String.fromCharCode(...digest));
}

function echoSession(session: Session, tag: string): boolean {
	const path = new URL(session.url).pathname;
	if (path !== "/echo") return false;
	session.onDatagram = (data) => {
		// Test hook: this exact payload makes the server close the session.
		if (new TextDecoder().decode(data) === "close-me") session.close(42, "server bye");
		else session.sendDatagram(data);
	};
	session.onStream = (stream) => {
		if (!stream.bidi) return;
		stream.onData = (data, fin) => {
			if (data.length > 0) stream.write(data.slice()).catch((err) => console.log(`${tag} echo write failed: ${String(err)}`));
			if (fin) stream.finish();
		};
	};
	return true;
}

async function serveEcho(channel: DatagramChannel, env: Env, label: string, lossTest: boolean): Promise<void> {
	const tag = `[${label}${lossTest ? " loss-test" : ""}]`;
	const report = await serveWebTransport(
		channel,
		{
			certPem: env.TLS_CERT_PEM,
			keyPem: env.TLS_KEY_PEM,
			dropOutgoing: lossTest ? { count: 1, minBytes: 1000 } : undefined,
			traceDatagrams: lossTest ? 80 : 0,
			log: (line) => console.log(`${tag} ${line}`),
		},
		{ onSession: (session) => echoSession(session, tag) },
	);
	console.log(`${tag} flow done ${JSON.stringify(report)}`);
	recentFlows.push(report);
	if (recentFlows.length > 50) recentFlows.shift();
}

function relayAuthorized(request: Request, token: string): boolean {
	const enc = new TextEncoder();
	const given = enc.encode(request.headers.get("authorization") ?? "");
	const expected = enc.encode(`Bearer ${token}`);
	return given.byteLength === expected.byteLength && crypto.subtle.timingSafeEqual(given, expected);
}

function relay(request: Request, env: Env, ctx: ExecutionContext): Response {
	if (!env.RELAY_TOKEN || !relayAuthorized(request, env.RELAY_TOKEN)) return new Response("forbidden", { status: 403 });
	if (request.headers.get("upgrade") !== "websocket") return new Response("expected websocket", { status: 426 });
	const lossTest = new URL(request.url).searchParams.get("loss") === "1";
	const { 0: client, 1: server } = new WebSocketPair();
	// One WebSocket carries one relayed UDP flow; each binary message is one UDP payload.
	ctx.waitUntil(serveEcho(webSocketChannel(server, "relay"), env, "relay", lossTest));
	return new Response(null, { status: 101, webSocket: client });
}

export default {
	async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		const url = new URL(request.url);
		if (url.pathname === "/cert-hash") return Response.json({ sha256: await certSha256(env.TLS_CERT_PEM) });
		if (url.pathname === "/relay") return relay(request, env, ctx);
		if (url.pathname === "/selftest") {
			const t0 = performance.now();
			try {
				const result = selfTestHandshake(env.TLS_CERT_PEM, env.TLS_KEY_PEM, "localhost");
				return Response.json({ ok: true, result, wallMs: performance.now() - t0 });
			} catch (err) {
				return Response.json({ ok: false, error: String(err) }, { status: 500 });
			}
		}
		if (url.pathname === "/flows" && env.EXPOSE_FLOWS === "1") return Response.json(recentFlows);
		if (url.pathname === "/") return new Response(testPage, { headers: { "content-type": "text/html; charset=utf-8" } });
		return new Response("not found", { status: 404 });
	},

	async connect(socket: Socket, env: Env): Promise<void> {
		if (socket.protocol !== "udp") {
			await socket.close();
			return;
		}
		const channel = await udpChannel(socket);
		const info = await socket.opened;
		const localPort = info.localAddress?.split(":").pop();
		const lossTest = env.LOSS_TEST_PORT !== undefined && localPort === env.LOSS_TEST_PORT;
		await serveEcho(channel, env, info.remoteAddress ?? "?", lossTest);
	},
};
