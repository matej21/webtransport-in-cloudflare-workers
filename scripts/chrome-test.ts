// Runs the test page in real Chrome (Playwright, channel "chrome") against a WebTransport endpoint.
// Certificate pinning uses serverCertificateHashes; certificate verification stays enabled.
// Usage: bun scripts/chrome-test.ts --page http://localhost:5492/ --url https://127.0.0.1:4433/echo
//        [--loss https://127.0.0.1:4434/echo] [--only session,datagrams] [--json out.json] [--headed]
import { writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { chromium } from "playwright";

const { values } = parseArgs({
	options: {
		page: { type: "string", default: "http://localhost:5492/" },
		url: { type: "string", default: "https://127.0.0.1:4433/echo" },
		loss: { type: "string" },
		hash: { type: "string" },
		only: { type: "string" },
		json: { type: "string" },
		headed: { type: "boolean", default: false },
		"net-log": { type: "string" },
		seconds: { type: "string" },
	},
});

const args = values["net-log"] ? [`--log-net-log=${values["net-log"]}`, "--net-log-capture-mode=Everything"] : [];
const browser = await chromium.launch({ channel: "chrome", headless: !values.headed, args });
const version = browser.version();
const page = await browser.newPage();
const consoleLines: string[] = [];
page.on("console", (m) => consoleLines.push(`[${m.type()}] ${m.text()}`));
await page.goto(values.seconds ? `${values.page}?seconds=${values.seconds}` : values.page);
async function fetchCertHash(): Promise<string> {
	const body: unknown = await (await fetch(new URL("/cert-hash", values.page))).json();
	if (typeof body === "object" && body !== null && "sha256" in body && typeof body.sha256 === "string") return body.sha256;
	throw new Error("unexpected /cert-hash response");
}
const hash = values.hash ?? (await fetchCertHash());

const only = values.only?.split(",");
// The page exposes window.wtTests; call it via an expression string (the page script is untyped).
const call = only
	? `(async () => { const r = {}; for (const n of ${JSON.stringify(only)}) { const t0 = performance.now(); try { r[n] = await window.wtTests.tests[n](n === "loss" ? ${JSON.stringify(values.loss ?? values.url)} : ${JSON.stringify(values.url)}, ${JSON.stringify(hash)}); } catch (e) { r[n] = { ok: false, error: String(e && e.stack || e) }; } r[n].ms = +(performance.now() - t0).toFixed(1); } return r; })()`
	: `window.wtTests.runAll(${JSON.stringify(values.url)}, ${JSON.stringify(hash)}, ${JSON.stringify(values.loss ?? null)})`;
const results: unknown = await page.evaluate(call);
await browser.close();

const report = { chrome: version, page: values.page, url: values.url, loss: values.loss ?? null, at: new Date().toISOString(), results, console: consoleLines.filter((l) => !l.startsWith("[log]")).slice(0, 50) };
console.log(JSON.stringify(report, null, 2));
if (values.json) await writeFile(values.json, JSON.stringify(report, null, 2));
const failed = typeof results === "object" && results !== null ? Object.entries(results).filter(([, r]) => !(typeof r === "object" && r !== null && "ok" in r && r.ok === true)).map(([k]) => k) : ["(no results)"];
if (failed.length > 0) {
	console.error(`FAILED: ${failed.join(", ")}`);
	process.exit(1);
}
