import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { networkInterfaces } from "node:os";
import { join } from "node:path";

const certsDir = join(process.cwd(), "certs");
mkdirSync(certsDir, { recursive: true });

const certPath = join(certsDir, "cert.pem");
const keyPath = join(certsDir, "key.pem");

// Collect local IPv4 addresses automatically
const ips = new Set<string>(["127.0.0.1"]);
const dnsNames = new Set<string>(["localhost"]);

const nets = networkInterfaces();
for (const addrs of Object.values(nets)) {
  if (!addrs) continue;
  for (const addr of addrs) {
    if (addr.family === "IPv4" && !addr.internal) {
      ips.add(addr.address);
    }
  }
}

// Allow passing extra hosts/IPs via CLI: `bun run gen-cert 192.168.1.42 chat.local`
for (const arg of process.argv.slice(2)) {
  const trimmed = arg.trim();
  if (!trimmed) continue;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(trimmed)) {
    ips.add(trimmed);
  } else {
    dnsNames.add(trimmed);
  }
}

const sanEntries: string[] = [];
let idx = 1;
for (const d of dnsNames) sanEntries.push(`DNS.${idx++} = ${d}`);
idx = 1;
for (const ip of ips) sanEntries.push(`IP.${idx++} = ${ip}`);

const opensslConfPath = join(certsDir, ".openssl.cnf");
const opensslConf = `[req]
default_bits = 2048
prompt = no
default_md = sha256
x509_extensions = v3_req
distinguished_name = dn

[dn]
C = US
O = AMS Chat
CN = localhost

[v3_req]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
${sanEntries.join("\n")}
`;

writeFileSync(opensslConfPath, opensslConf);

const proc = Bun.spawnSync(
  [
    "openssl",
    "req",
    "-x509",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
    "-days",
    "365",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-config",
    opensslConfPath,
  ],
  { stdout: "pipe", stderr: "pipe" }
);

rmSync(opensslConfPath, { force: true });

if (proc.exitCode !== 0) {
  console.error("Failed to generate SSL certificate:", new TextDecoder().decode(proc.stderr));
  process.exit(1);
}

console.log("Generated self-signed SSL certificate:");
console.log("  Cert:", certPath);
console.log("  Key: ", keyPath);
console.log("  SANs:", [...dnsNames, ...ips].join(", "));
console.log("  Exists:", existsSync(certPath) && existsSync(keyPath));
