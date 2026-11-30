import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { networkInterfaces } from "node:os";
import { join } from "node:path";

const certsDir = join(process.cwd(), "certs");
mkdirSync(certsDir, { recursive: true });

const caCertPath = join(certsDir, "ca.pem");
const caKeyPath = join(certsDir, "ca-key.pem");
const certPath = join(certsDir, "cert.pem");
const keyPath = join(certsDir, "key.pem");
const csrPath = join(certsDir, "server.csr");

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

const caConfPath = join(certsDir, ".ca.cnf");
const serverConfPath = join(certsDir, ".server.cnf");

writeFileSync(
  caConfPath,
  `[req]
prompt = no
default_md = sha256
x509_extensions = v3_ca
distinguished_name = dn

[dn]
C = US
O = AMS Chat
CN = AMS Chat Local Root CA

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
`
);

writeFileSync(
  serverConfPath,
  `[req]
prompt = no
default_md = sha256
req_extensions = v3_req
distinguished_name = dn

[dn]
C = US
O = AMS Chat
CN = localhost

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
${sanEntries.join("\n")}
`
);

function runOpenSsl(args: string[]) {
  const proc = Bun.spawnSync(["openssl", ...args], { stdout: "pipe", stderr: "pipe" });
  if (proc.exitCode !== 0) {
    throw new Error(new TextDecoder().decode(proc.stderr) || `openssl ${args[0]} failed`);
  }
}

try {
  // 1. Generate Local Root CA (if missing, or reuse existing CA so trusted devices stay trusted)
  if (!existsSync(caCertPath) || !existsSync(caKeyPath)) {
    runOpenSsl([
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-days",
      "1825",
      "-keyout",
      caKeyPath,
      "-out",
      caCertPath,
      "-config",
      caConfPath,
    ]);
  }

  // 2. Generate Server Key + CSR
  runOpenSsl([
    "req",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
    "-keyout",
    keyPath,
    "-out",
    csrPath,
    "-config",
    serverConfPath,
  ]);

  // 3. Sign Server Cert with Local Root CA
  runOpenSsl([
    "x509",
    "-req",
    "-in",
    csrPath,
    "-CA",
    caCertPath,
    "-CAkey",
    caKeyPath,
    "-CAcreateserial",
    "-out",
    certPath,
    "-days",
    "365",
    "-sha256",
    "-extfile",
    serverConfPath,
    "-extensions",
    "v3_req",
  ]);
} finally {
  rmSync(caConfPath, { force: true });
  rmSync(serverConfPath, { force: true });
  rmSync(csrPath, { force: true });
}

console.log("Generated CA + signed SSL certificate:");
console.log("  Root CA:", caCertPath, "(install as CA certificate on Android/Desktop to allow PWA install)");
console.log("  Cert:   ", certPath);
console.log("  Key:    ", keyPath);
console.log("  SANs:   ", [...dnsNames, ...ips].join(", "));
