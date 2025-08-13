# Phase 4 - Security Testing and Ethical and Legal Considerations

App: React (UploadBox) + Express (ExpressApp) + MongoDB
URLs (local):

- Frontend dev: http://localhost:5173

- Backend (prod-like): http://127.0.0.1:3000 (serves /UploadBox/dist after build)

**How to Run**

# 1) Frontend build

```bash
cd UploadBox
npm install
npm run build
```

# 2) Backend

```bash
cd ../ExpressApp
npm install
node app.js
```

# -> server started at port 3000

**Part A — Test Your Application**
![ZAP screenshot](image.png)
![ZAP screenshot1](image-1.png)

## What I Tested

1. Manual “attack” tests
   ![Manual “attack” tests](image-2.png)

2. npm audit

- Ran npm audit in both projects.

- Action: upgraded minor/patch versions when available; remaining low-severity items were in dev-only tooling and not in runtime path. No criticals left.

- Tip for marker: npm audit --production on ExpressApp shows zero high/critical after updates.

3. Automated scan — OWASP ZAP

### - Targets:

- 1.Dev frontend: http://localhost:5173 (for header/hidden-file hygiene in dev)

- 2.Backend (prod-like): http://127.0.0.1:3000 (primary)

### - Findings (before fixes, backend 3000):

- 1.CSP: “No fallback directives”, style-src 'unsafe-inline'

- 2.Hidden File Found: /\_darcs, /BitKeeper

- 3.Suspicious Comments (minified after build)

- 4.Info: HSTS detected, HTTP/3, framework detection

### - Fixes applied (details below):

- 1.Strict CSP/helmet (added base-uri, form-action, removed inline styles, set nosniff, frame-ancestors 'none')

- 2.Global deny for hidden/VCS/backup paths (404), plus explicit app.all(/^\/\_darcs…)

- 3.Dotfiles denied in static

- 4.Rate limiting, HPP, NoSQL key sanitizer

- After fixes: CSP findings resolved; hidden file alerts removed (return 404). Informational items (tech detected, user-agent fuzzer) remain as expected.

## Detected Vulnerabilities & Fixes

![Detected Vulnerabilities & Fixes](image-3.png)

**Part B — Fix Vulnerabilities (What I changed in code)**

### - Express app.js (highlights):

- 1.helmet() + helmet.contentSecurityPolicy(...) with strict directives.

- 2.Global header middleware sets CSP, X-Frame-Options: DENY, X-Content-Type-Options: nosniff for everything (including static/404).

- 3.Compression, body size limits, hpp(), rateLimit on API prefixes.

- 4.NoSQL key sanitizer (Express v5-safe) that recursively removes $ and . in request objects.

- 5.Global 404 blocker for hidden/VCS/backup paths before routes/static + explicit app.all(/^\/\_darcs…).

- 6.Static serving with dotfiles:'deny' and SPA fallback placed after the deny rules.

### - Vite (dev) hardening (5173):

- 1.Dev CSP headers (allow only 'self' + HMR WS), removed inline styles.

- 2.Dev middleware to block .git, backups, .DS_Store, etc.

- 3.with terser.

### - Re-validation: reran ZAP on http://127.0.0.1:3000. CSP issues resolved, “Hidden File Found” → 0 after hard 404, only informational items remain.

**Reflection (B)**

### Fixing issues exposed a few challenges:

- 1.Order matters in Express: the SPA catch-all was returning 200 for unknown paths, masking hidden directory probes. Moving deny middleware before static/SPA was crucial.

- 2.Library compatibility (Express v5): express-mongo-sanitize attempted to overwrite req.query which is a getter in v5. I replaced it with a custom sanitizer that mutates keys in place.

- 3.Balancing CSP strictness vs. developer experience: removing style-src 'unsafe-inline' can break styles when inline CSS sneaks in. The longer-term fix is to eliminate inline styles entirely; for dev we use headers only, and production is strict.

- Continuous improvement ideas: add automated security headers tests, integrate SAST/Dep scans into CI (e.g., npm audit --audit-level=high, dockle/trivy if containerized), and add an allow-list for downloadable file types.

**Part C — Ethical & Legal Considerations**

## Ethical Responsibilities of Security Professionals

- 1.Authorized scope only: All testing was performed on my local environment (127.0.0.1) and code I control.

- 2.Least harm: I used synthetic data, avoided destructive payloads, and verified fixes on local builds.

- 3.Transparency & logging: Documented all tests/runbooks and kept terminal/ZAP screenshots for the instructor.

- 4.Defense-in-depth mindset: Applied layered mitigations (CSP, HPP, sanitizer, deny rules, rate limits).

## Legal Implications of Security Testing

- 1.Data protection & privacy: No real personal data was processed. If deployed in Canada, PIPEDA would apply; if serving EU residents, GDPR; in California, CCPA. Logs should avoid storing secrets/PII.

- 2.Acceptable Use: If testing third-party systems, explicit written permission would be required.

- 3.Retention & disclosure: Vulnerability data (evidence, screenshots) should be retained securely and shared only with authorized stakeholders.

## Reflection (C)

- 1.Ethical issues noticed: potential leakage via comments/paths. I limited exposure (removed comments, blocked hidden paths).

- 2. Risk mitigation: tested only on localhost; ensured fixes did not introduce new privacy risks (e.g., kept tokens in headers, not URLs).

- 3.Integrity & legality: maintained an audit trail of changes and scans; if deployed, I’d add consent notices and a privacy policy.

**Part D — Documenting the Security Process**

## Security Testing — Step by Step

- 1.Baseline run

  UploadBox: npm run build

  ExpressApp: node app.js (port 3000)

  Verified headers:curl -I http://127.0.0.1:3000

- 2.Manual tests

  NoSQL payloads in login/comment requests

  XSS strings in comment fields

  Hidden/VCS/backup path probes (/\_darcs, /.git, etc.)

- 3.npm audit

  Ran in both projects, upgraded patch/minor packages.

- 4. ZAP scans

  Target: http://127.0.0.1:3000

  Spider + AJAX Spider; recorded alerts.

- 5.Mitigations

  Helmet CSP & security headers; remove inline styles; HPP; rateLimit; custom sanitizer; deny rules; static dotfiles deny.

## Vulnerability Fixes — What I changed

- CSP/headers: strict policy, nosniff, frameguard, enforced globally.

- NoSQL injection: custom key sanitizer (Express v5-compatible).

- Hidden files: global blocker + explicit 404 on /\_darcs etc.; deny dotfiles.

- Parameter pollution: hpp().

- Rate limiting: 60 req/min on /user, /file, /comment.

- Build hygiene: terser removes comments; dev strips comments and blocks hidden files.

## Tool Used

![Tool Used](image-4.png)

**Lessons Learned**

- Security headers (especially CSP) catch entire classes of bugs.

- Route order and fall-through matter; SPA catch-alls can mask vulnerabilities.

- Library compatibility can introduce new risks—understand framework upgrades (Express v5) and adapt.
