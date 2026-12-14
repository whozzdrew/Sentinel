import dns from 'node:dns/promises';
import tls from 'node:tls';
import type { SecurityFinding, WebAssessmentTarget } from '@sentinel/types';
import { computeFingerprint } from './sast.js';

export interface WebAssessmentResult {
  targetUrl: string;
  statusCode?: number;
  tlsProtocol?: string;
  certificateDaysRemaining?: number;
  certificateIssuer?: string;
  headersChecked: Record<string, string | null>;
  dnsChecks: {
    hasSpf: boolean;
    hasDmarc: boolean;
    hasCaa: boolean;
  };
  findings: SecurityFinding[];
}

export async function verifyDomainOwnership(
  target: WebAssessmentTarget
): Promise<{ verified: boolean; reason: string }> {
  if (target.verificationMethod === 'dns_txt') {
    try {
      const records = await dns.resolveTxt(target.domain);
      const flat = records.map((r) => r.join(''));
      const found = flat.some((r) => r.includes(target.verificationToken));
      return found
        ? { verified: true, reason: 'DNS TXT verification record matched.' }
        : {
            verified: false,
            reason: `TXT record containing "${target.verificationToken}" not found on ${target.domain}.`,
          };
    } catch (err) {
      return {
        verified: false,
        reason: `DNS TXT lookup failed: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  // HTTP /.well-known/sentinel-verification.txt
  try {
    const url = new URL('/.well-known/sentinel-verification.txt', target.baseUrl);
    const res = await fetch(url.toString(), { signal: AbortSignal.timeout(8000) });
    if (!res.ok) {
      return {
        verified: false,
        reason: `Verification URL returned HTTP ${res.status}.`,
      };
    }
    const text = (await res.text()).trim();
    if (text.includes(target.verificationToken)) {
      return { verified: true, reason: 'HTTP well-known verification token matched.' };
    }
    return {
      verified: false,
      reason: 'Verification file did not contain expected token.',
    };
  } catch (err) {
    return {
      verified: false,
      reason: `HTTP verification request failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

async function inspectTls(
  hostname: string,
  port: number
): Promise<{ protocol?: string; daysRemaining?: number; issuer?: string; error?: string }> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: hostname, port, servername: hostname, timeout: 6000, rejectUnauthorized: false },
      () => {
        const protocol = socket.getProtocol() ?? undefined;
        const cert = socket.getPeerCertificate();
        let daysRemaining: number | undefined;
        if (cert?.valid_to) {
          const exp = new Date(cert.valid_to).getTime();
          daysRemaining = Math.floor((exp - Date.now()) / (1000 * 60 * 60 * 24));
        }
        const rawIssuer = cert?.issuer?.O ?? cert?.issuer?.CN;
        const issuer = Array.isArray(rawIssuer) ? rawIssuer[0] : rawIssuer;
        socket.end();
        resolve({ protocol, daysRemaining, issuer });
      }
    );
    socket.on('error', (err) => {
      resolve({ error: err.message });
    });
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ error: 'TLS handshake timed out' });
    });
  });
}

export async function runAuthorizedWebAssessment(
  target: WebAssessmentTarget
): Promise<WebAssessmentResult> {
  if (!target.verified) {
    throw new Error(
      `Domain "${target.domain}" is not verified. Complete ownership verification before running a web assessment.`
    );
  }

  const parsedUrl = new URL(target.baseUrl);
  const findings: SecurityFinding[] = [];
  const now = new Date().toISOString();

  const addFinding = (
    ruleId: string,
    title: string,
    severity: SecurityFinding['severity'],
    cweId: string,
    description: string,
    evidence: string,
    impact: string,
    remediation: string
  ) => {
    const fp = computeFingerprint([ruleId, target.baseUrl, evidence]);
    findings.push({
      id: `fnd_${fp}`,
      ruleId,
      title,
      severity,
      confidence: 'confirmed',
      category: 'web',
      status: 'open',
      cweId,
      owaspCategory: 'A05:2021 Security Misconfiguration',
      location: {
        filePath: target.baseUrl,
        startLine: 1,
        endLine: 1,
      },
      description,
      evidence,
      impact,
      remediation,
      fingerprint: fp,
      source: 'deterministic',
      createdAt: now,
      updatedAt: now,
    });
  };

  // 1. HTTP Headers & Cookie Passive Analysis
  const headersChecked: Record<string, string | null> = {};
  let statusCode: number | undefined;

  const response = await fetch(target.baseUrl, {
    method: 'GET',
    redirect: 'manual',
    signal: AbortSignal.timeout(10000),
    headers: { 'User-Agent': 'Sentinel-Security-Assessment/1.0' },
  });
  statusCode = response.status;

  const securityHeaders = [
    'content-security-policy',
    'strict-transport-security',
    'x-frame-options',
    'x-content-type-options',
    'referrer-policy',
    'permissions-policy',
  ];

  for (const h of securityHeaders) {
    headersChecked[h] = response.headers.get(h);
  }

  if (!headersChecked['content-security-policy']) {
    addFinding(
      'SNTL-WEB-HDR-001',
      'Missing Content-Security-Policy (CSP) Header',
      'medium',
      'CWE-693',
      'The target response does not include a Content-Security-Policy header.',
      'HTTP response header "Content-Security-Policy" is absent.',
      'Without CSP, browsers cannot restrict script execution origins, increasing XSS blast radius.',
      'Configure a strict Content-Security-Policy header tailored to your application assets.'
    );
  }

  if (parsedUrl.protocol === 'https:' && !headersChecked['strict-transport-security']) {
    addFinding(
      'SNTL-WEB-HDR-002',
      'Missing Strict-Transport-Security (HSTS) Header',
      'medium',
      'CWE-319',
      'HTTPS endpoint does not send a Strict-Transport-Security header.',
      'HTTP response header "Strict-Transport-Security" is absent.',
      'Users may be vulnerable to SSL stripping or protocol downgrade attacks on initial visits.',
      'Set `Strict-Transport-Security: max-age=31536000; includeSubDomains`.'
    );
  }

  if (!headersChecked['x-content-type-options']) {
    addFinding(
      'SNTL-WEB-HDR-003',
      'Missing X-Content-Type-Options Header',
      'low',
      'CWE-693',
      'The `X-Content-Type-Options: nosniff` header is missing.',
      'HTTP response header "X-Content-Type-Options" is absent.',
      'Browsers may MIME-sniff responses into executable content types.',
      'Add `X-Content-Type-Options: nosniff` to all responses.'
    );
  }

  if (!headersChecked['x-frame-options']) {
    addFinding(
      'SNTL-WEB-HDR-004',
      'Missing X-Frame-Options Clickjacking Protection',
      'low',
      'CWE-1021',
      'Neither X-Frame-Options nor a CSP frame-ancestors directive was detected.',
      'HTTP response header "X-Frame-Options" is absent.',
      'The application could be embedded inside a malicious iframe for clickjacking attacks.',
      'Set `X-Frame-Options: DENY` or `SAMEORIGIN`, and configure CSP `frame-ancestors`.'
    );
  }

  // Cookie checks
  const setCookie = response.headers.get('set-cookie');
  if (setCookie) {
    if (!/httponly/i.test(setCookie)) {
      addFinding(
        'SNTL-WEB-CK-001',
        'Cookie Missing HttpOnly Attribute',
        'medium',
        'CWE-1004',
        'A Set-Cookie header lacks the HttpOnly flag.',
        'Set-Cookie header detected without HttpOnly.',
        'Client-side scripts can read the cookie value via `document.cookie` during an XSS event.',
        'Add the `HttpOnly` attribute to all session and authentication cookies.'
      );
    }
    if (parsedUrl.protocol === 'https:' && !/secure/i.test(setCookie)) {
      addFinding(
        'SNTL-WEB-CK-002',
        'Cookie Missing Secure Attribute',
        'medium',
        'CWE-614',
        'A Set-Cookie header on an HTTPS origin lacks the Secure flag.',
        'Set-Cookie header detected without Secure.',
        'Cookies may be transmitted over unencrypted HTTP connections.',
        'Add the `Secure` attribute to cookies.'
      );
    }
  }

  // 2. TLS inspection
  let tlsProtocol: string | undefined;
  let certificateDaysRemaining: number | undefined;
  let certificateIssuer: string | undefined;
  if (parsedUrl.protocol === 'https:') {
    const port = parsedUrl.port ? Number(parsedUrl.port) : 443;
    const tlsInfo = await inspectTls(parsedUrl.hostname, port);
    tlsProtocol = tlsInfo.protocol;
    certificateDaysRemaining = tlsInfo.daysRemaining;
    certificateIssuer = tlsInfo.issuer;

    if (tlsProtocol && (tlsProtocol === 'TLSv1' || tlsProtocol === 'TLSv1.1')) {
      addFinding(
        'SNTL-WEB-TLS-001',
        `Deprecated TLS Protocol Negotiated (${tlsProtocol})`,
        'high',
        'CWE-327',
        `The server negotiated deprecated protocol ${tlsProtocol}.`,
        `TLS handshake negotiated ${tlsProtocol}`,
        'Legacy TLS versions have known cryptographic weaknesses.',
        'Disable TLS 1.0 and 1.1; enforce TLS 1.2 and TLS 1.3.'
      );
    }
    if (certificateDaysRemaining !== undefined && certificateDaysRemaining < 14) {
      addFinding(
        'SNTL-WEB-TLS-002',
        'TLS Certificate Expiring Soon or Expired',
        certificateDaysRemaining <= 0 ? 'high' : 'medium',
        'CWE-295',
        `TLS certificate expires in ${certificateDaysRemaining} days.`,
        `Certificate valid_to remaining days: ${certificateDaysRemaining}`,
        'Expired certificates break TLS trust and expose users to security warnings or MitM.',
        'Renew and deploy a valid TLS certificate.'
      );
    }
  }

  // 3. DNS security checks (SPF, DMARC, CAA)
  let hasSpf = false;
  let hasDmarc = false;
  let hasCaa = false;
  try {
    const txt = await dns.resolveTxt(target.domain);
    hasSpf = txt.some((r) => r.join('').toLowerCase().startsWith('v=spf1'));
  } catch {
    // ignore DNS lookup errors on localhost/private hosts
  }
  try {
    const dmarc = await dns.resolveTxt(`_dmarc.${target.domain}`);
    hasDmarc = dmarc.some((r) => r.join('').toLowerCase().startsWith('v=dmarc1'));
  } catch {
    // ignore
  }
  try {
    const caa = await dns.resolveCaa(target.domain);
    hasCaa = caa.length > 0;
  } catch {
    // ignore
  }

  return {
    targetUrl: target.baseUrl,
    statusCode,
    tlsProtocol,
    certificateDaysRemaining,
    certificateIssuer,
    headersChecked,
    dnsChecks: { hasSpf, hasDmarc, hasCaa },
    findings,
  };
}
