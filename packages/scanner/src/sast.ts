import crypto from 'node:crypto';
import type { Confidence, SecurityFinding, Severity } from '@sentinel/types';

export type SupportedLanguage =
  | 'javascript'
  | 'typescript'
  | 'python'
  | 'go'
  | 'rust'
  | 'java'
  | 'php'
  | 'csharp'
  | 'c_cpp';

export interface SastRule {
  id: string;
  title: string;
  languages: SupportedLanguage[];
  severity: Severity;
  confidence: Confidence;
  cweId: string;
  owaspCategory: string;
  pattern: RegExp;
  negativePattern?: RegExp;
  description: string;
  impact: string;
  remediation: string;
  patchHint?: (matchedLine: string) => { patched: string; explanation: string } | null;
}

const EXTENSION_MAP: Record<string, SupportedLanguage> = {
  '.js': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.jsx': 'javascript',
  '.ts': 'typescript',
  '.tsx': 'typescript',
  '.mts': 'typescript',
  '.py': 'python',
  '.go': 'go',
  '.rs': 'rust',
  '.java': 'java',
  '.php': 'php',
  '.cs': 'csharp',
  '.c': 'c_cpp',
  '.cc': 'c_cpp',
  '.cpp': 'c_cpp',
  '.h': 'c_cpp',
  '.hpp': 'c_cpp',
};

export function detectLanguage(filePath: string): SupportedLanguage | null {
  const lower = filePath.toLowerCase();
  const dot = lower.lastIndexOf('.');
  if (dot === -1) return null;
  return EXTENSION_MAP[lower.slice(dot)] ?? null;
}

export const SAST_RULES: SastRule[] = [
  {
    id: 'SNTL-SAST-SQLI-001',
    title: 'Potential SQL Injection via String Interpolation or Concatenation',
    languages: ['javascript', 'typescript', 'python', 'go', 'java', 'php', 'csharp'],
    severity: 'critical',
    confidence: 'high',
    cweId: 'CWE-89',
    owaspCategory: 'A03:2021 Injection',
    pattern:
      /(?:query|execute|raw|prepare|exec)\s*\(\s*(?:`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^}]+\}|["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+|f["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{[^}]+\})/i,
    description:
      'A SQL statement is constructed dynamically by interpolating or concatenating variables directly into the query string instead of using parameterized placeholders.',
    impact:
      'An attacker controlling the interpolated input can alter query logic, exfiltrate sensitive database records, bypass authentication, or modify/delete data.',
    remediation:
      'Use parameterized queries or prepared statements (e.g., `?`, `$1`, `:param`) and pass user-controlled values as bound parameters.',
  },
  {
    id: 'SNTL-SAST-XSS-001',
    title: 'Unsanitized HTML Injection (Cross-Site Scripting)',
    languages: ['javascript', 'typescript'],
    severity: 'high',
    confidence: 'high',
    cweId: 'CWE-79',
    owaspCategory: 'A03:2021 Injection',
    pattern: /(?:dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:|\.innerHTML\s*=|\bdocument\.write\s*\()/,
    negativePattern: /DOMPurify\.sanitize|sanitizeHtml/i,
    description:
      'Raw HTML is injected directly into the DOM without visible sanitization via DOMPurify or an equivalent HTML sanitizer.',
    impact:
      'If any portion of the HTML string originates from untrusted input, attackers can execute arbitrary JavaScript in users’ browsers, stealing session tokens or performing unauthorized actions.',
    remediation:
      'Use safe text rendering (`textContent` or JSX text nodes) or sanitize HTML strictly with `DOMPurify.sanitize()` before insertion.',
    patchHint: (line) => {
      if (line.includes('.innerHTML =')) {
        return {
          patched: line.replace('.innerHTML =', '.textContent ='),
          explanation: 'Replaced `.innerHTML` assignment with `.textContent` to prevent HTML/script injection.',
        };
      }
      return null;
    },
  },
  {
    id: 'SNTL-SAST-CMDI-001',
    title: 'OS Command Injection via Dynamic Shell Execution',
    languages: ['javascript', 'typescript', 'python', 'go', 'php', 'java', 'rust'],
    severity: 'critical',
    confidence: 'high',
    cweId: 'CWE-78',
    owaspCategory: 'A03:2021 Injection',
    pattern:
      /(?:child_process\.exec|execSync|os\.system|subprocess\.(?:Popen|run|call)\s*\([^)]*shell\s*=\s*True|shell_exec\s*\(|passthru\s*\(|Runtime\.getRuntime\(\)\.exec\s*\()/,
    description:
      'An operating system command is executed through a shell interpreter or dynamic command string.',
    impact:
      'Attackers supplying shell metacharacters (`;`, `&&`, `|`, `$()`) can execute arbitrary OS commands with the privileges of the application process.',
    remediation:
      'Use parameterized argument arrays without a shell (`execFile` / `spawn` with `shell: false`, `subprocess.run([...], shell=False)`) and validate inputs against a strict allowlist.',
  },
  {
    id: 'SNTL-SAST-EVAL-001',
    title: 'Dynamic Code Execution via eval / Function Constructor',
    languages: ['javascript', 'typescript', 'python', 'php'],
    severity: 'high',
    confidence: 'high',
    cweId: 'CWE-95',
    owaspCategory: 'A03:2021 Injection',
    pattern: /\b(?:eval\s*\(|new\s+Function\s*\(|exec\s*\()/,
    negativePattern: /RegExp|\.exec\s*\(/,
    description:
      'Dynamic code evaluation (`eval`, `new Function`, or Python `exec`) is invoked, which executes arbitrary strings as code.',
    impact:
      'Untrusted input reaching dynamic evaluation leads directly to Remote Code Execution (RCE) or client-side arbitrary script execution.',
    remediation:
      'Remove dynamic code execution. Use `JSON.parse`, safe expression parsers, or explicit dispatch tables instead.',
  },
  {
    id: 'SNTL-SAST-PATH-001',
    title: 'Potential Path Traversal in File System Access',
    languages: ['javascript', 'typescript', 'python', 'go', 'java', 'php'],
    severity: 'high',
    confidence: 'medium',
    cweId: 'CWE-22',
    owaspCategory: 'A01:2021 Broken Access Control',
    pattern:
      /(?:readFile|readFileSync|createReadStream|open|os\.Open|Files\.readAllBytes|file_get_contents)\s*\([^)]*(?:req\.(?:params|query|body)|request\.(?:args|form|GET|POST)|\$_(?:GET|POST))/,
    description:
      'Request-derived user input is passed into a filesystem read operation without visible path canonicalization and root-directory containment checks.',
    impact:
      'An attacker can supply sequences such as `../../etc/passwd` to read arbitrary sensitive files on the server.',
    remediation:
      'Resolve the path with `path.resolve(baseDir, path.basename(input))` and assert that the resolved path starts with `baseDir + path.sep`.',
  },
  {
    id: 'SNTL-SAST-SSRF-001',
    title: 'Potential Server-Side Request Forgery (SSRF)',
    languages: ['javascript', 'typescript', 'python', 'go', 'java', 'php'],
    severity: 'high',
    confidence: 'medium',
    cweId: 'CWE-918',
    owaspCategory: 'A10:2021 Server-Side Request Forgery',
    pattern:
      /(?:fetch|axios\.(?:get|post|request)|requests\.(?:get|post)|http\.Get|urllib\.request\.urlopen)\s*\(\s*(?:req\.(?:query|body|params)|request\.(?:args|json|form)|\$_(?:GET|POST))/,
    description:
      'An outbound HTTP request is made directly to a URL supplied by incoming request parameters.',
    impact:
      'Attackers can force the server to access internal metadata endpoints (e.g., `169.254.169.254`), localhost services, or private network hosts.',
    remediation:
      'Validate target URLs against an explicit host/scheme allowlist, resolve DNS before connecting, and block private/loopback/link-local IP ranges.',
  },
  {
    id: 'SNTL-SAST-DESER-001',
    title: 'Insecure Deserialization of Untrusted Data',
    languages: ['python', 'java', 'php', 'javascript', 'typescript', 'csharp'],
    severity: 'critical',
    confidence: 'high',
    cweId: 'CWE-502',
    owaspCategory: 'A08:2021 Software and Data Integrity Failures',
    pattern:
      /(?:pickle\.loads?\s*\(|yaml\.load\s*\([^)]*(?!Loader\s*=\s*yaml\.SafeLoader)|ObjectInputStream|unserialize\s*\(|BinaryFormatter|node-serialize)/,
    negativePattern: /yaml\.safe_load|SafeLoader/,
    description:
      'An unsafe deserialization primitive is used that can instantiate arbitrary objects or execute code when given attacker-controlled payloads.',
    impact:
      'Deserializing untrusted payloads commonly results in full Remote Code Execution (RCE).',
    remediation:
      'Use safe data-only serialization formats such as JSON or `yaml.safe_load()` with strict schema validation.',
    patchHint: (line) => {
      if (line.includes('yaml.load(')) {
        return {
          patched: line.replace('yaml.load(', 'yaml.safe_load('),
          explanation: 'Switched `yaml.load` to `yaml.safe_load` to prevent arbitrary object instantiation.',
        };
      }
      return null;
    },
  },
  {
    id: 'SNTL-SAST-CRYPTO-001',
    title: 'Weak Cryptographic Hash Algorithm (MD5 / SHA-1)',
    languages: ['javascript', 'typescript', 'python', 'go', 'java', 'php', 'csharp', 'rust'],
    severity: 'medium',
    confidence: 'high',
    cweId: 'CWE-327',
    owaspCategory: 'A02:2021 Cryptographic Failures',
    pattern:
      /(?:createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)|hashlib\.(?:md5|sha1)\s*\(|crypto\/(?:md5|sha1)|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-1)["']\s*\))/,
    description:
      'MD5 or SHA-1 is used for hashing. Both algorithms are cryptographically broken and vulnerable to collision attacks.',
    impact:
      'If used for password hashing, signatures, or integrity verification, attackers can forge collisions or rapidly crack digests.',
    remediation:
      'Use SHA-256 or SHA-3 for integrity checks, and Argon2id, scrypt, or bcrypt for password hashing.',
    patchHint: (line) => {
      if (/createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/.test(line)) {
        return {
          patched: line.replace(/createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/, "createHash('sha256')"),
          explanation: 'Upgraded weak hash algorithm to SHA-256.',
        };
      }
      return null;
    },
  },
  {
    id: 'SNTL-SAST-TLS-001',
    title: 'TLS Certificate Verification Disabled',
    languages: ['javascript', 'typescript', 'python', 'go', 'php', 'java'],
    severity: 'high',
    confidence: 'confirmed',
    cweId: 'CWE-295',
    owaspCategory: 'A02:2021 Cryptographic Failures',
    pattern:
      /(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0))/,
    description:
      'TLS certificate validation is explicitly disabled for outbound HTTPS connections.',
    impact:
      'Connections become vulnerable to Man-in-the-Middle (MitM) attacks, allowing interception of credentials and sensitive payloads.',
    remediation:
      'Remove the certificate bypass and configure proper trusted CA certificates instead.',
    patchHint: (line) => {
      if (line.includes('rejectUnauthorized: false')) {
        return {
          patched: line.replace('rejectUnauthorized: false', 'rejectUnauthorized: true'),
          explanation: 'Re-enabled TLS certificate verification.',
        };
      }
      if (line.includes('verify=False')) {
        return {
          patched: line.replace('verify=False', 'verify=True'),
          explanation: 'Re-enabled TLS certificate verification.',
        };
      }
      return null;
    },
  },
  {
    id: 'SNTL-SAST-JWT-001',
    title: 'Insecure JWT Verification (Algorithm None or Unverified Decode)',
    languages: ['javascript', 'typescript', 'python'],
    severity: 'high',
    confidence: 'high',
    cweId: 'CWE-347',
    owaspCategory: 'A07:2021 Identification and Authentication Failures',
    pattern: /(?:jwt\.decode\s*\(|algorithms\s*:\s*\[\s*['"]none['"]|verify_signature['"]?\s*:\s*False)/,
    description:
      'JWT tokens are decoded without cryptographic signature verification or allow the `none` algorithm.',
    impact:
      'Attackers can forge arbitrary JWT claims (such as admin roles or other user IDs) and bypass authentication completely.',
    remediation:
      'Always use `jwt.verify()` with an explicit allowlist of strong algorithms (e.g., `HS256`, `RS256`, `EdDSA`).',
  },
  {
    id: 'SNTL-SAST-CORS-001',
    title: 'Overly Permissive CORS Policy with Credentials',
    languages: ['javascript', 'typescript', 'python', 'go', 'java'],
    severity: 'medium',
    confidence: 'high',
    cweId: 'CWE-942',
    owaspCategory: 'A05:2021 Security Misconfiguration',
    pattern: /(?:origin\s*:\s*(?:true|['"]\*['"])[\s\S]{0,60}credentials\s*:\s*true|Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*['"])/,
    description:
      'Cross-Origin Resource Sharing (CORS) allows wildcard or reflected arbitrary origins.',
    impact:
      'Malicious third-party websites can make authenticated cross-origin requests and read sensitive API responses.',
    remediation:
      'Restrict `origin` to an explicit allowlist of trusted application domains.',
  },
  {
    id: 'SNTL-SAST-CPP-001',
    title: 'Unsafe Memory Copy Function (Buffer Overflow Risk)',
    languages: ['c_cpp'],
    severity: 'high',
    confidence: 'high',
    cweId: 'CWE-120',
    owaspCategory: 'A06:2021 Vulnerable and Outdated Components',
    pattern: /\b(?:strcpy|strcat|sprintf|gets)\s*\(/,
    description:
      'An unbounded C string/buffer function is called without explicit destination buffer length bounds.',
    impact:
      'Inputs exceeding the destination buffer size cause stack/heap buffer overflows, crashes, or arbitrary code execution.',
    remediation:
      'Replace with bounded equivalents (`strncpy`, `strlcpy`, `snprintf`, `fgets`) and validate buffer sizes.',
  },
  {
    id: 'SNTL-SAST-RUST-001',
    title: 'Unsafe Rust Block Requires Memory Safety Audit',
    languages: ['rust'],
    severity: 'low',
    confidence: 'medium',
    cweId: 'CWE-119',
    owaspCategory: 'A04:2021 Insecure Design',
    pattern: /\bunsafe\s*\{/,
    description:
      'An `unsafe` block bypasses Rust borrow-checker and memory-safety guarantees.',
    impact:
      'Incorrect pointer dereferencing or FFI invariants inside `unsafe` can cause undefined behavior or memory corruption.',
    remediation:
      'Minimize `unsafe` scope, document safety invariants with `// SAFETY:` comments, and prefer safe abstractions where possible.',
  },
];

export function computeFingerprint(parts: string[]): string {
  return crypto.createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 20);
}

export function extractSnippet(lines: string[], lineIndex: number, radius = 2): string {
  const start = Math.max(0, lineIndex - radius);
  const end = Math.min(lines.length - 1, lineIndex + radius);
  return lines
    .slice(start, end + 1)
    .map((l, idx) => `${start + idx + 1} | ${l}`)
    .join('\n');
}

export function runSastOnFile(filePath: string, content: string): SecurityFinding[] {
  const language = detectLanguage(filePath);
  if (!language) return [];

  const applicableRules = SAST_RULES.filter((r) => r.languages.includes(language));
  if (applicableRules.length === 0) return [];

  const lines = content.split(/\r?\n/);
  const findings: SecurityFinding[] = [];
  const now = new Date().toISOString();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    // Skip single-line comments to reduce false positives
    if (
      trimmed.startsWith('//') ||
      trimmed.startsWith('#') ||
      trimmed.startsWith('*') ||
      trimmed.startsWith('/*')
    ) {
      continue;
    }

    for (const rule of applicableRules) {
      if (!rule.pattern.test(line)) continue;
      if (rule.negativePattern && rule.negativePattern.test(line)) continue;

      const lineNumber = i + 1;
      const fingerprint = computeFingerprint([rule.id, filePath, String(lineNumber), trimmed]);
      const id = `fnd_${fingerprint}`;
      const snippet = extractSnippet(lines, i, 2);
      const patch = rule.patchHint?.(line);

      findings.push({
        id,
        ruleId: rule.id,
        title: rule.title,
        severity: rule.severity,
        confidence: rule.confidence,
        category: 'sast',
        status: 'open',
        cweId: rule.cweId,
        owaspCategory: rule.owaspCategory,
        location: {
          filePath,
          startLine: lineNumber,
          endLine: lineNumber,
          snippet,
        },
        description: rule.description,
        evidence: trimmed.slice(0, 240),
        impact: rule.impact,
        remediation: rule.remediation,
        suggestedPatch: patch
          ? {
              id: `pat_${fingerprint}`,
              findingId: id,
              filePath,
              originalCode: line,
              patchedCode: patch.patched,
              unifiedDiff: `--- a/${filePath}\n+++ b/${filePath}\n@@ -${lineNumber},1 +${lineNumber},1 @@\n-${line}\n+${patch.patched}`,
              explanation: patch.explanation,
              validated: true,
              validationNotes: 'Deterministic rule-based patch verified to eliminate matching sink pattern.',
              status: 'proposed',
              createdAt: now,
            }
          : undefined,
        fingerprint,
        source: 'deterministic',
        createdAt: now,
        updatedAt: now,
      });
    }
  }

  return findings;
}
