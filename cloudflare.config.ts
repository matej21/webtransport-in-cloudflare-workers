import { bindings, defineConfig, triggers } from "cf/config";
import * as diag from "./diag/src/index.ts" with { type: "cf-worker" };
import * as wt from "./src/index.ts" with { type: "cf-worker" };

// Account: set CLOUDFLARE_ACCOUNT_ID when the login has access to more than one account.
const accountId = process.env.CLOUDFLARE_ACCOUNT_ID;
const compatibilityDate = "2026-12-16";

// `--mode diag` selects the diagnostic UDP echo; any other mode the WebTransport endpoint.
// `cf dev` evaluates with mode "development", `cf deploy` with "production".
export default defineConfig(({ mode }) => {
	if (mode === "diag") {
		return {
			accountId,
			worker: {
				name: "wt-spike-udp-diag",
				compatibilityDate,
				entrypoint: diag,
				triggers: [triggers.connect({ protocol: "udp", port: Number(process.env.DIAG_UDP_PORT ?? 9000) })],
			},
		};
	}
	const dev = mode === "development";
	return {
		accountId,
		worker: {
			name: "wt-spike",
			compatibilityDate,
			entrypoint: wt,
			// Workers Logs carry per-invocation CPU time, the only CPU figure the spike reports.
			observability: { enabled: true },
			triggers: [
				triggers.connect({ protocol: "udp", port: 4433 }),
				// Second local port for the handshake-loss test.
				dev && triggers.connect({ protocol: "udp", port: 4434 }),
			].filter((t) => t !== false),
			env: {
				TLS_CERT_PEM: bindings.secret(),
				TLS_KEY_PEM: bindings.secret(),
				// Guards /relay, the UDP-over-WebSocket test path used while Spectrum is unavailable.
				RELAY_TOKEN: bindings.secret(),
				LOSS_TEST_PORT: dev && bindings.text("4434"),
				EXPOSE_FLOWS: dev && bindings.text("1"),
			},
		},
	};
});
