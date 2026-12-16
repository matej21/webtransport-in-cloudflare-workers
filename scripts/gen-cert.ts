// Generates a short-lived ECDSA P-256 certificate for WebTransport `serverCertificateHashes`.
// Chrome requires: ECDSA P-256 (secp256r1), validity <= 14 days, SHA-256 hash of the DER cert.
// The private key goes to certs/ and .dev.vars (both gitignored) and is never printed.
// Usage: bun scripts/gen-cert.ts [--days 10] [--host wt.example.com]
import { execFileSync } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";

const { values } = parseArgs({
	options: {
		days: { type: "string", default: "10" },
		host: { type: "string", multiple: true, default: [] },
		out: { type: "string", default: "certs" },
		"dev-vars": { type: "string", default: ".dev.vars" },
	},
});
const days = Number(values.days);
if (!(days >= 1 && days <= 13)) throw new Error("--days must be 1..13 (Chrome allows at most 14 days)");

const out = values.out;
mkdirSync(out, { recursive: true, mode: 0o700 });
const keyPath = `${out}/key.pem`;
const certPath = `${out}/cert.pem`;
const san = ["DNS:localhost", "IP:127.0.0.1", "IP:::1", ...values.host.map((h) => `DNS:${h}`)].join(",");

execFileSync("openssl", ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", keyPath], {
	stdio: ["ignore", "ignore", "inherit"],
});
chmodSync(keyPath, 0o600);
execFileSync(
	"openssl",
	["req", "-new", "-x509", "-key", keyPath, "-out", certPath, "-days", String(days), "-subj", "/CN=wt-spike", "-addext", `subjectAltName=${san}`, "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=serverAuth"],
	{ stdio: ["ignore", "ignore", "inherit"] },
);

const certPem = readFileSync(certPath, "utf8");
const cert = new X509Certificate(certPem);
const hash = createHash("sha256").update(cert.raw).digest();
writeFileSync(`${out}/hash.json`, JSON.stringify({ sha256Base64: hash.toString("base64"), sha256Hex: hash.toString("hex"), validTo: cert.validTo }, null, 2));

// wrangler dev reads secrets from .dev.vars; keep it gitignored.
const keyPem = readFileSync(keyPath, "utf8");
const json = (s: string) => JSON.stringify(s);
writeFileSync(values["dev-vars"], `TLS_CERT_PEM=${json(certPem)}\nTLS_KEY_PEM=${json(keyPem)}\n`, { mode: 0o600 });

console.log(`certificate ${certPath} (valid to ${cert.validTo}, SAN ${san})`);
console.log(`sha256 ${hash.toString("base64")}`);
console.log(`private key written to ${keyPath} and ${values["dev-vars"]} (not printed)`);
