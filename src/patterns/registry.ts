import { Pattern } from '../types.js';

export const owaspPatterns: Pattern[] = [
  {
    id: 'OWASP-001',
    name: 'Cross-Site Scripting (XSS)',
    description: 'Detects potential XSS vulnerabilities where user input may be reflected in HTML without proper sanitization.',
    severity: 'high',
    cweId: 'CWE-79',
    query: `AssignmentExpression > MemberExpression[property.name=/innerHTML|outerHTML|insertAdjacentHTML/]`,
    remediation: 'Use DOMPurify or a similar library to sanitize user input before rendering. Example: element.innerHTML = DOMPurify.sanitize(userInput);'
  },
  {
    id: 'OWASP-002',
    name: 'SQL Injection',
    description: 'Detects SQL queries built with string concatenation or template literals using user input.',
    severity: 'critical',
    cweId: 'CWE-89',
    query: `CallExpression[callee.type='MemberExpression'][callee.property.name=/query|execute|all|any|raw|escape/]`,
    remediation: 'Use parameterized queries or prepared statements instead of string concatenation. Example: db.query("SELECT * FROM users WHERE id = ?", [userId]);'
  },
  {
    id: 'OWASP-003',
    name: 'Command Injection',
    description: 'Detects usage of dangerous functions that execute shell commands with user-controlled input.',
    severity: 'critical',
    cweId: 'CWE-78',
    query: `CallExpression[callee.type='MemberExpression'][callee.property.name=/exec|execSync|spawn|spawnSync|execFile|execFileSync|system|passthrough/]`,
    remediation: 'Avoid shell execution when possible. If required, validate and sanitize all user input thoroughly, or use execFile with explicit argument arrays.'
  },
  {
    id: 'OWASP-004',
    name: 'Eval Usage',
    description: 'Detects usage of eval(), Function(), or similar dynamic code execution with potentially user-controlled input.',
    severity: 'high',
    cweId: 'CWE-95',
    query: `CallExpression[callee.name=/eval|Function/]`,
    remediation: 'Avoid eval() entirely. Use JSON.parse() for JSON data, or structure your code to not require dynamic execution.'
  },
  {
    id: 'OWASP-005',
    name: 'Path Traversal',
    description: 'Detects file path operations that may allow path traversal attacks.',
    severity: 'high',
    cweId: 'CWE-22',
    query: `CallExpression[callee.name=/readFile|readFileSync|open|createReadStream|stat|statSync|lstat|lstatSync|access|accessSync|realpath|realpathSync/]`,
    remediation: 'Validate and sanitize all file paths. Use path.resolve() and ensure paths stay within the intended directory. Consider using a whitelist of allowed paths.'
  },
  {
    id: 'OWASP-006',
    name: 'Insecure Deserialization',
    description: 'Detects usage of unsafe deserialization methods that could lead to code execution.',
    severity: 'critical',
    cweId: 'CWE-502',
    query: `CallExpression[callee.name=/deserialize|parse|load|decode/]`,
    remediation: 'Use secure serialization formats like JSON. If YAML is required, use safeLoad() from js-yaml with a schema that limits types. Never deserialize untrusted data.'
  },
  {
    id: 'OWASP-007',
    name: 'Hardcoded Secrets',
    description: 'Detects potential hardcoded passwords, API keys, or secrets in source code.',
    severity: 'critical',
    cweId: 'CWE-798',
    query: `VariableDeclarator > Literal[value=/password|secret|api[_-]?key|token|credential|auth/i]`,
    remediation: 'Move secrets to environment variables or a secure secrets manager. Use process.env.SECRET_NAME and never commit secrets to version control.'
  },
  {
    id: 'OWASP-008',
    name: 'Weak Cryptography',
    description: 'Detects usage of weak cryptographic algorithms or improper cryptographic implementation.',
    severity: 'high',
    cweId: 'CWE-327',
    query: `CallExpression[callee.name=/md5|sha1|des|rc4|createCipher|createDecipher/]`,
    remediation: 'Use strong cryptographic algorithms like AES-256-GCM or ChaCha20-Poly1305. Use crypto.randomBytes() for generating cryptographic keys and IVs.'
  },
  {
    id: 'OWASP-009',
    name: 'XML External Entity (XXE)',
    description: 'Detects XML parsing that may be vulnerable to XXE attacks.',
    severity: 'high',
    cweId: 'CWE-611',
    query: `CallExpression[callee.name=/parseFromString|loadXML|loadXMLAsync|xmlParser|DOMParser/]`,
    remediation: 'Disable external entity processing in XML parsers. For DOMParser, ensure external entities are not expanded. Use JSON instead of XML when possible.'
  },
  {
    id: 'OWASP-010',
    name: 'Insecure Randomness',
    description: 'Detects usage of Math.random() for security-sensitive purposes.',
    severity: 'medium',
    cweId: 'CWE-338',
    query: `CallExpression[callee.name='random']`,
    remediation: 'Use crypto.randomBytes() or crypto.randomUUID() for security-sensitive randomness. Example: crypto.randomBytes(16).toString("hex");'
  },
  {
    id: 'OWASP-011',
    name: 'Cross-Site Request Forgery (CSRF)',
    description: 'Detects missing CSRF protection in request handlers.',
    severity: 'medium',
    cweId: 'CWE-352',
    query: `CallExpression[callee.name=/post|put|patch|delete|get/]`,
    remediation: 'Implement CSRF tokens for state-changing operations. Use the SameSite cookie attribute and verify Origin/Referer headers.'
  },
  {
    id: 'OWASP-012',
    name: 'Server-Side Request Forgery (SSRF)',
    description: 'Detects URL fetching with user-controlled input that could lead to SSRF.',
    severity: 'high',
    cweId: 'CWE-918',
    query: `CallExpression[callee.name=/fetch|axios|get|post|request|getURL|getUri|http\.request|https\.request/]`,
    remediation: 'Validate and whitelist allowed domains/IPs. Use URL parsing to verify the destination. Implement firewall rules to block internal IP ranges.'
  },
  {
    id: 'OWASP-013',
    name: 'Prototype Pollution',
    description: 'Detects potential prototype pollution vulnerabilities in object merging or property assignment.',
    severity: 'high',
    cweId: 'CWE-1321',
    query: `CallExpression[callee.name=/merge|assign|extend|deepMerge|_.merge|Object\.assign/]`,
    remediation: 'Validate and sanitize keys when merging objects. Use Object.create(null) for prototype-free objects. Implement property path validation.'
  },
  {
    id: 'OWASP-014',
    name: 'Zip Slip',
    description: 'Detects potential zip slip vulnerabilities when extracting archives.',
    severity: 'high',
    cweId: 'CWE-22',
    query: `CallExpression[callee.name=/extract|extractAll|unzip|gunzip|extractZip/]`,
    remediation: 'Validate that the destination path is within the intended directory. Use path.resolve() and check that the normalized path starts with the base directory.'
  },
  {
    id: 'OWASP-015',
    name: 'Regex Injection (ReDoS)',
    description: 'Detects potentially vulnerable regular expressions that could cause denial of service.',
    severity: 'medium',
    cweId: 'CWE-1333',
    query: `NewExpression[callee.name=/RegExp/] | CallExpression[callee.name=/RegExp/]`,
    remediation: 'Avoid user-controlled regex patterns. Use atomic groups and possessive quantifiers to prevent catastrophic backtracking. Test regex with pathological input.'
  }
];

export function getPatternById(id: string): Pattern | undefined {
  return owaspPatterns.find(p => p.id === id);
}

export function getPatternsBySeverity(severity: string): Pattern[] {
  return owaspPatterns.filter(p => p.severity === severity);
}

export function getAllPatterns(): Pattern[] {
  return [...owaspPatterns];
}
