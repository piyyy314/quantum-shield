import express, { type Request, type Response } from 'express';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import tls from 'node:tls';
import net from 'node:net';
import fs from 'node:fs/promises';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type {
  AuditSummary,
  CBOMEntry,
  CryptoAsset,
  PolicyFinding,
  PrimitiveCategory,
  RuntimeEnvironmentInfo,
  TLSCertificateInfo,
  TLSScanResult,
} from '../src/types/quantum.ts';
import { classifyPrimitiveRisk, evaluateTlsPosture } from '../src/engine/moscaRisk.ts';
import { scanPolicyContent } from '../src/engine/policyScanner.ts';
import { parsePackageJsonManifest, parseTextManifest } from '../src/engine/cbomBuilder.ts';

const execFileAsync = promisify(execFile);

const HOSTNAME_REGEX = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

const IPV4_NON_GLOBAL_CIDRS = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.88.99.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '224.0.0.0/4',
  '240.0.0.0/4',
] as const;

const IPV6_NON_GLOBAL_CIDRS = [
  ['2001::', 23],
  ['2001:db8::', 32],
  ['2001:2::', 48],
  ['2001:10::', 28],
  ['2001:20::', 28],
  ['2002::', 16],
  ['3fff::', 20],
] as const;

function ipv4ToNumber(ip: string): number | null {
  if (!net.isIPv4(ip)) return null;
  return ip.split('.').reduce((value, octet) => ((value << 8) | Number(octet)) >>> 0, 0);
}

function ipv4InCidr(ip: string, cidr: string): boolean {
  const [network, prefixText] = cidr.split('/');
  const addressNumber = ipv4ToNumber(ip);
  const networkNumber = ipv4ToNumber(network);
  const prefix = Number(prefixText);
  if (addressNumber === null || networkNumber === null || !Number.isInteger(prefix)) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((addressNumber & mask) >>> 0) === ((networkNumber & mask) >>> 0);
}

function ipv6ToBigInt(ip: string): bigint | null {
  if (!net.isIPv6(ip) || ip.includes('%')) return null;
  let address = ip.toLowerCase();

  if (address.includes('.')) {
    const lastColon = address.lastIndexOf(':');
    const ipv4Part = address.slice(lastColon + 1);
    const ipv4Number = ipv4ToNumber(ipv4Part);
    if (ipv4Number === null) return null;
    const high = ((ipv4Number >>> 16) & 0xffff).toString(16);
    const low = (ipv4Number & 0xffff).toString(16);
    address = address.slice(0, lastColon + 1) + high + ':' + low;
  }

  const halves = address.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const zeroCount = 8 - left.length - right.length;
  if ((halves.length === 1 && zeroCount !== 0) || (halves.length === 2 && zeroCount < 1)) return null;
  const groups = [...left, ...Array(Math.max(0, zeroCount)).fill('0'), ...right];
  if (groups.length !== 8 || groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return null;

  return groups.reduce((value, group) => (value << 16n) | BigInt(parseInt(group, 16)), 0n);
}

function ipv6InCidr(ip: string, network: string, prefix: number): boolean {
  const address = ipv6ToBigInt(ip);
  const base = ipv6ToBigInt(network);
  if (address === null || base === null || prefix < 0 || prefix > 128) return false;
  const shift = BigInt(128 - prefix);
  return (address >> shift) === (base >> shift);
}

export function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    return IPV4_NON_GLOBAL_CIDRS.some((cidr) => ipv4InCidr(ip, cidr));
  }

  if (net.isIPv6(ip)) {
    const address = ipv6ToBigInt(ip);
    if (address === null) return true;

    // Only globally allocated unicast space (2000::/3) is eligible for probing.
    if ((address >> 125n) !== 1n) return true;
    return IPV6_NON_GLOBAL_CIDRS.some(([network, prefix]) =>
      ipv6InCidr(ip, network, prefix)
    );
  }

  return true;
}

export function validateScanTarget(host: unknown, port: unknown): { host: string; port: number } {
  if (typeof host !== 'string') {
    throw new Error('Target host must be a valid domain name string.');
  }
  const cleanHost = host.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
  if (!HOSTNAME_REGEX.test(cleanHost)) {
    throw new Error('Invalid hostname format. Provide a valid public FQDN (e.g., nist.gov or cloudflare.com).');
  }

  const parsedPort = port === undefined ? 443 : Number(port);
  if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
    throw new Error('Port must be an integer between 1 and 65535.');
  }

  return { host: cleanHost, port: parsedPort };
}

function getRuntimeEnvironmentInfo(): RuntimeEnvironmentInfo {
  const ciphers = crypto.getCiphers();
  const tls13Supported = tls.DEFAULT_MAX_VERSION === 'TLSv1.3';
  const fipsMode = typeof crypto.getFips === 'function' ? crypto.getFips() === 1 : false;

  return {
    nodeVersion: process.version,
    opensslVersion: process.versions.openssl || 'unknown',
    cipherCount: ciphers.length,
    tls13Supported,
    fipsMode,
    platform: `${process.platform} (${process.arch})`,
    timestamp: new Date().toISOString(),
  };
}

async function probeOpenSslBrief(ip: string, host: string, port: number): Promise<{
  kexGroup?: string;
  signatureType?: string;
  hashUsed?: string;
}> {
  try {
    const target = net.isIPv6(ip) ? `[${ip}]:${port}` : `${ip}:${port}`;
    const { stdout, stderr } = await execFileAsync(
      'openssl',
      ['s_client', '-connect', target, '-servername', host, '-brief'],
      { timeout: 4000 }
    ).catch((err: { stdout?: string; stderr?: string }) => ({
      stdout: err.stdout || '',
      stderr: err.stderr || '',
    }));

    const combined = `${stdout}\n${stderr}`;
    const tempKeyMatch = /Server Temp Key:\s*(.+)/i.exec(combined);
    const sigMatch = /Signature type:\s*(.+)/i.exec(combined);
    const hashMatch = /Hash used:\s*(.+)/i.exec(combined);

    return {
      kexGroup: tempKeyMatch?.[1]?.trim(),
      signatureType: sigMatch?.[1]?.trim(),
      hashUsed: hashMatch?.[1]?.trim(),
    };
  } catch {
    return {};
  }
}

async function probeHybridMlKem(ip: string, host: string, port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: ip,
        port,
        servername: host,
        ecdhCurve: 'X25519MLKEM768',
        rejectUnauthorized: false,
        timeout: 3500,
      },
      () => {
        socket.end();
        resolve(true);
      }
    );
    socket.on('timeout', () => {
      socket.destroy();
      resolve(false);
    });
    socket.on('error', () => {
      resolve(false);
    });
  });
}

export async function performLiveTlsScan(host: string, port: number): Promise<TLSScanResult> {
  const startedAt = Date.now();
  const resolved = await dns.lookup(host, { all: true });
  if (!resolved.length) {
    throw new Error(`DNS resolution returned no addresses for ${host}.`);
  }

  const allowPrivate = process.env.ALLOW_PRIVATE_TLS_SCAN === 'true';
  const publicRecord = resolved.find((r) => !isPrivateOrReservedIp(r.address));
  if (!publicRecord && !allowPrivate) {
    throw new Error(`Target ${host} resolved to a private or reserved IP address, which is blocked by SSRF policy.`);
  }
  const targetIp = (publicRecord ?? resolved[0]).address;

  const tlsData = await new Promise<{
    protocol: string;
    cipherName: string;
    ephemeralKex: string;
    cert: TLSCertificateInfo | null;
    sigAlgHint: string;
  }>((resolve, reject) => {
    const socket = tls.connect(
      {
        host: targetIp,
        port,
        servername: host,
        rejectUnauthorized: false,
        timeout: 5000,
      },
      () => {
        try {
          const protocol = socket.getProtocol() || 'Unknown';
          const cipher = socket.getCipher();
          const cipherName = cipher?.standardName || cipher?.name || 'Unknown';
          const eph = socket.getEphemeralKeyInfo();
          const ephString =
            eph && 'type' in eph && eph.type
              ? `${eph.type}${'name' in eph && eph.name ? ` (${eph.name})` : ''}${'size' in eph && eph.size ? ` ${eph.size}-bit` : ''}`
              : '';

          const x509 = socket.getPeerX509Certificate();
          let certInfo: TLSCertificateInfo | null = null;
          let sigAlgHint = 'Unknown';

          if (x509) {
            const keyType = x509.publicKey.asymmetricKeyType || 'unknown';
            const keyDetails = x509.publicKey.asymmetricKeyDetails || {};
            const keyBits =
              keyDetails.modulusLength ??
              (keyDetails.namedCurve === 'prime256v1' ? 256 : keyDetails.namedCurve === 'secp384r1' ? 384 : null);

            const validToMs = Date.parse(x509.validTo);
            const daysRemaining = Number.isNaN(validToMs)
              ? 0
              : Math.ceil((validToMs - Date.now()) / (1000 * 60 * 60 * 24));

            const sanRaw = x509.subjectAltName || '';
            const subjectAltNames = sanRaw
              .split(',')
              .map((s) => s.trim().replace(/^DNS:/, ''))
              .filter(Boolean)
              .slice(0, 12);

            sigAlgHint = keyType === 'ec' ? `ECDSA (${keyDetails.namedCurve || 'P-256'})` : keyType.toUpperCase();

            certInfo = {
              subject: x509.subject.replace(/\n/g, ', '),
              issuer: x509.issuer.replace(/\n/g, ', '),
              serialNumber: x509.serialNumber,
              validFrom: x509.validFrom,
              validTo: x509.validTo,
              daysRemaining,
              publicKeyType: keyType.toUpperCase(),
              publicKeyBits: keyBits,
              fingerprint256: x509.fingerprint256,
              subjectAltNames,
            };
          }

          socket.end();
          resolve({
            protocol,
            cipherName,
            ephemeralKex: ephString,
            cert: certInfo,
            sigAlgHint,
          });
        } catch (err) {
          socket.destroy();
          reject(err);
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      reject(new Error(`TLS handshake timed out after 5000ms connecting to ${host}:${port}.`));
    });
    socket.on('error', (err) => {
      reject(new Error(`TLS connection failed for ${host}:${port}: ${err.message}`));
    });
  });

  const [openSslMeta, supportsMlKemHybrid] = await Promise.all([
    probeOpenSslBrief(targetIp, host, port),
    tlsData.protocol === 'TLSv1.3' ? probeHybridMlKem(targetIp, host, port) : Promise.resolve(false),
  ]);
  const latencyMs = Date.now() - startedAt;

  const keyExchange = supportsMlKemHybrid
    ? 'X25519MLKEM768 (FIPS 203 Hybrid)'
    : openSslMeta.kexGroup || tlsData.ephemeralKex || `${tlsData.cipherName} Ephemeral`;
  const signatureAlgorithm = openSslMeta.signatureType
    ? `${openSslMeta.signatureType}${openSslMeta.hashUsed ? ` with ${openSslMeta.hashUsed}` : ''}`
    : tlsData.sigAlgHint;

  const posture = evaluateTlsPosture({
    tlsVersion: tlsData.protocol,
    keyExchange,
    signatureAlgorithm,
    publicKeyType: tlsData.cert?.publicKeyType,
    publicKeyBits: tlsData.cert?.publicKeyBits,
  });

  return {
    host,
    port,
    ip: targetIp,
    tlsVersion: tlsData.protocol,
    cipherSuite: tlsData.cipherName,
    keyExchange,
    signatureAlgorithm,
    quantumSafeGrade: posture.quantumSafeGrade,
    quantumSafetyScore: posture.quantumSafetyScore,
    isHybridPQC: posture.isHybridPQC,
    latencyMs,
    scannedAt: new Date().toISOString(),
    certificate: tlsData.cert,
    recommendations: posture.recommendations,
  };
}

export async function collectWorkspaceFiles(dir: string, rootDir: string, acc: string[] = []): Promise<string[]> {
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error('Workspace scan incomplete: cannot read directory ' + (path.relative(rootDir, dir) || '.') + ': ' + detail);
  }

  for (const entry of entries) {
    if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === '.git') {
      continue;
    }

    const fullPath = path.join(dir, entry.name);
    // Never follow symbolic links outside the selected workspace tree.
    if (entry.isSymbolicLink()) {
      continue;
    }
    if (entry.isDirectory()) {
      await collectWorkspaceFiles(fullPath, rootDir, acc);
    } else if (entry.isFile() && /\.(ts|tsx|js|jsx|json|env\.example)$/i.test(entry.name)) {
      acc.push(fullPath);
    }
  }

  return acc;
}

async function buildLiveWorkspaceInventory(rootDir: string): Promise<{
  assets: CryptoAsset[];
  cbomEntries: CBOMEntry[];
  workspaceFilesScanned: number;
  workspaceFindings: PolicyFinding[];
  runtime: RuntimeEnvironmentInfo;
}> {
  const now = new Date().toISOString();
  const runtime = getRuntimeEnvironmentInfo();
  const assets: CryptoAsset[] = [];

  // 1. Read real package.json to discover cryptographic dependencies
  let cbomEntries: CBOMEntry[] = [];
  try {
    const pkgRaw = await fs.readFile(path.join(rootDir, 'package.json'), 'utf8');
    cbomEntries = parsePackageJsonManifest(pkgRaw, 'package.json');
  } catch {
    cbomEntries = [];
  }

  // 2. A manifest entry proves declaration only, not active runtime use or validation.
  const hasNoblePqc = cbomEntries.some((entry) => entry.component === '@noble/post-quantum');
  if (hasNoblePqc) {
    assets.push({
      id: 'declared-pqc-kem',
      name: 'Declared PQC KEM Dependency (@noble/post-quantum)',
      system: 'Workspace dependency manifest',
      algorithm: 'ML-KEM / hybrid APIs (runtime invocation unverified)',
      keySize: 0,
      primitiveType: 'PQC Native',
      quantumRisk: 'HIGH',
      shelfLifeYears: 0,
      migrationTimeMonths: 0,
      recommendedPQC: 'Verify resolved version, reachable runtime use, test vectors, and implementation assurance',
      notes: 'Manifest declaration only. This scan does not prove the dependency is installed, imported, invoked, configured, interoperable, or FIPS validated.',
      source: 'workspace',
      discoveredAt: now,
    });

    assets.push({
      id: 'declared-pqc-signatures',
      name: 'Declared PQC Signature Dependency (@noble/post-quantum)',
      system: 'Workspace dependency manifest',
      algorithm: 'ML-DSA / SLH-DSA APIs (runtime invocation unverified)',
      keySize: 0,
      primitiveType: 'PQC Native',
      quantumRisk: 'HIGH',
      shelfLifeYears: 0,
      migrationTimeMonths: 0,
      recommendedPQC: 'Verify resolved version, reachable runtime use, test vectors, and implementation assurance',
      notes: 'Manifest declaration only. This scan does not prove the dependency is installed, imported, invoked, configured, interoperable, or FIPS validated.',
      source: 'workspace',
      discoveredAt: now,
    });
  }

  // 3. OpenSSL version strings do not prove provider availability or a negotiated PQC group.
  assets.push({
    id: 'runtime-openssl-tls',
    name: 'Host TLS Transport Stack (OpenSSL ' + runtime.opensslVersion + ')',
    system: 'Node.js ' + runtime.nodeVersion + ' (' + runtime.platform + ')',
    algorithm: 'TLS capabilities pending provider and live-handshake verification',
    keySize: 0,
    primitiveType: 'Asymmetric',
    quantumRisk: 'HIGH',
    shelfLifeYears: 0,
    migrationTimeMonths: 0,
    recommendedPQC: 'Verify provider capability and negotiated X25519MLKEM768 group against a controlled endpoint',
    notes: 'OpenSSL version alone does not prove ML-KEM provider availability, Node.js linkage, enabled groups, or successful hybrid negotiation. No PQC capability is inferred here.',
    source: 'runtime',
    discoveredAt: now,
  });

  assets.push({
    id: 'runtime-webcrypto-hash',
    name: 'Key Fingerprint & Symmetric Primitive Engine (Web Crypto)',
    system: `Node.js ${runtime.nodeVersion} WebCrypto / OpenSSL`,
    algorithm: 'SHA-256 / AES-256-GCM',
    keySize: 256,
    primitiveType: 'Symmetric',
    quantumRisk: 'COMPLIANT',
    shelfLifeYears: 15,
    migrationTimeMonths: 0,
    recommendedPQC: 'AES-256-GCM / SHA-384 (Grover-Resilient)',
    notes: 'Used for live cryptographic key fingerprinting and symmetric integrity verification.',
    source: 'runtime',
    discoveredAt: now,
  });

  // 4. Scan real workspace files for cryptographic policy issues
  const files = await collectWorkspaceFiles(rootDir, rootDir);
  const workspaceFindings: PolicyFinding[] = [];
  for (const filePath of files) {
    try {
      const content = await fs.readFile(filePath, 'utf8');
      const rel = path.relative(rootDir, filePath).replace(/\\/g, '/');
      const found = scanPolicyContent(content, rel);
      workspaceFindings.push(...found);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(`Workspace scan incomplete: cannot read ${path.relative(rootDir, filePath)}: ${detail}`);
    }
  }

  return {
    assets,
    cbomEntries,
    workspaceFilesScanned: files.length,
    workspaceFindings,
    runtime,
  };
}

export function createApp(options?: { rootDir?: string }) {
  const rootDir = options?.rootDir ?? process.cwd();
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Live in-memory extension store for user-added assets & live TLS scan imports
  const customAssets: CryptoAsset[] = [];

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      service: 'quantumshield-suite',
      runtime: getRuntimeEnvironmentInfo(),
    });
  });

  app.get('/api/inventory', async (_req: Request, res: Response) => {
    try {
      const live = await buildLiveWorkspaceInventory(rootDir);
      res.json({
        assets: [...customAssets, ...live.assets],
        runtime: live.runtime,
        cbomCount: live.cbomEntries.length,
        workspaceFilesScanned: live.workspaceFilesScanned,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to inspect workspace inventory.' });
    }
  });

  app.post('/api/inventory', (req: Request, res: Response) => {
    const { name, system, algorithm, keySize, primitiveType, shelfLifeYears, migrationTimeMonths, notes } = req.body ?? {};
    if (!name || typeof name !== 'string' || !algorithm || typeof algorithm !== 'string') {
      res.status(400).json({ error: 'Asset name and algorithm are required.' });
      return;
    }

    const validPrimitives: PrimitiveCategory[] = ['Asymmetric', 'Symmetric', 'Hash', 'PQC Hybrid', 'PQC Native'];
    const pType: PrimitiveCategory = validPrimitives.includes(primitiveType) ? primitiveType : 'Asymmetric';
    const numericKeySize = Number(keySize) > 0 ? Number(keySize) : 256;
    const evaluation = classifyPrimitiveRisk(algorithm, numericKeySize, pType);

    const newAsset: CryptoAsset = {
      id: `ast-${crypto.randomUUID().slice(0, 8)}`,
      name: name.trim(),
      system: typeof system === 'string' && system.trim() ? system.trim() : 'Custom System',
      algorithm: algorithm.trim(),
      keySize: numericKeySize,
      primitiveType: pType,
      quantumRisk: evaluation.risk,
      shelfLifeYears: Math.max(1, Number(shelfLifeYears) || 5),
      migrationTimeMonths: Math.max(0, Number(migrationTimeMonths) || 6),
      recommendedPQC: evaluation.recommendedPQC,
      notes: typeof notes === 'string' && notes.trim() ? notes.trim() : 'Added via live cryptographic inventory.',
      source: 'manual',
      discoveredAt: new Date().toISOString(),
    };

    customAssets.unshift(newAsset);
    res.status(201).json(newAsset);
  });

  app.delete('/api/inventory/:id', (req: Request, res: Response) => {
    const idx = customAssets.findIndex((a) => a.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Custom asset not found or is a live runtime baseline asset.' });
      return;
    }
    const [removed] = customAssets.splice(idx, 1);
    res.json({ deleted: removed.id });
  });

  app.post('/api/tls-scan', async (req: Request, res: Response) => {
    try {
      const { host, port } = validateScanTarget(req.body?.host, req.body?.port);
      const result = await performLiveTlsScan(host, port);

      if (req.body?.recordInInventory) {
        const keyBits = result.certificate?.publicKeyBits ?? 256;
        const asset: CryptoAsset = {
          id: `tls-${host}-${port}`,
          name: `Live TLS Endpoint (${host}:${port})`,
          system: `IP ${result.ip} · ${result.tlsVersion}`,
          algorithm: `${result.keyExchange} / ${result.signatureAlgorithm}`,
          keySize: keyBits,
          primitiveType: result.isHybridPQC ? 'PQC Hybrid' : 'Asymmetric',
          quantumRisk:
            result.quantumSafeGrade === 'A+' || result.quantumSafeGrade === 'A'
              ? 'COMPLIANT'
              : result.quantumSafeGrade === 'B'
              ? 'MEDIUM'
              : 'CRITICAL',
          shelfLifeYears: 5,
          migrationTimeMonths: result.isHybridPQC ? 0 : 12,
          recommendedPQC: result.isHybridPQC
            ? 'Verify ML-DSA certificate chain migration'
            : 'Enable X25519MLKEM768 hybrid key exchange',
          notes: `Live TLS scan grade ${result.quantumSafeGrade} (${result.quantumSafetyScore}/100) via ${result.cipherSuite}.`,
          source: 'tls-scan',
          discoveredAt: result.scannedAt,
        };

        const existingIdx = customAssets.findIndex((a) => a.id === asset.id);
        if (existingIdx >= 0) {
          customAssets[existingIdx] = asset;
        } else {
          customAssets.unshift(asset);
        }
      }

      res.json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'TLS scan failed.';
      const status =
        message.includes('Invalid hostname') ||
        message.includes('Port must be') ||
        message.includes('Target host must') ||
        message.includes('SSRF policy')
          ? 400
          : 502;
      res.status(status).json({ error: message });
    }
  });

  app.get('/api/cbom', async (_req: Request, res: Response) => {
    try {
      const pkgRaw = await fs.readFile(path.join(rootDir, 'package.json'), 'utf8');
      const entries = parsePackageJsonManifest(pkgRaw, 'package.json');
      res.json({
        manifest: 'package.json',
        generatedAt: new Date().toISOString(),
        entries,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to build CBOM.' });
    }
  });

  app.post('/api/cbom/parse', (req: Request, res: Response) => {
    const { manifestType, content } = req.body ?? {};
    if (typeof content !== 'string' || !content.trim()) {
      res.status(400).json({ error: 'Manifest file content is required.' });
      return;
    }

    try {
      let entries: CBOMEntry[] = [];
      if (manifestType === 'package.json') {
        entries = parsePackageJsonManifest(content, 'uploaded package.json');
      } else if (
        manifestType === 'requirements.txt' ||
        manifestType === 'go.mod' ||
        manifestType === 'Cargo.toml'
      ) {
        entries = parseTextManifest(content, manifestType);
      } else {
        res.status(400).json({ error: 'Unsupported manifestType. Use package.json, requirements.txt, go.mod, or Cargo.toml.' });
        return;
      }

      res.json({
        manifest: manifestType,
        generatedAt: new Date().toISOString(),
        entries,
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? `Failed to parse manifest: ${err.message}` : 'Invalid manifest format.' });
    }
  });

  app.post('/api/policy-scan', (req: Request, res: Response) => {
    const { content, fileName } = req.body ?? {};
    if (typeof content !== 'string') {
      res.status(400).json({ error: 'Code or configuration content string is required.' });
      return;
    }
    const findings = scanPolicyContent(content, typeof fileName === 'string' ? fileName : undefined);
    res.json({
      scannedAt: new Date().toISOString(),
      linesScanned: content.split(/\r?\n/).length,
      findings,
    });
  });

  app.post('/api/audit', async (_req: Request, res: Response) => {
    try {
      const live = await buildLiveWorkspaceInventory(rootDir);
      const allAssets = [...customAssets, ...live.assets];
      const summary: AuditSummary = {
        auditId: crypto.randomUUID(),
        auditedAt: new Date().toISOString(),
        runtime: live.runtime,
        assetsDiscovered: allAssets.length,
        cbomComponentsCount: live.cbomEntries.length,
        workspaceFilesScanned: live.workspaceFilesScanned,
        workspaceFindings: live.workspaceFindings,
        assets: allAssets,
        cbomEntries: live.cbomEntries,
      };
      res.json(summary);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Workspace audit failed.' });
    }
  });

  return app;
}
