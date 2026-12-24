# CyberRisk

**Vulnerability Management & Risk Prioritization Workspace**

CyberRisk is a local, defensive exposure-management system for authorized security teams and cybersecurity labs. It separates identifying a vulnerability from evaluating its organizational priority, assigning remediation, tracking verification and accepting residual risk.

## Core modules

| Module | Function |
|---|---|
| Overview | Live database-driven counts, risk distribution, asset criticality matrix, prioritized queue |
| Asset inventory | Register systems and record owner, criticality, exposure and notes |
| Risk register | Record vulnerability references, evidence, source-reported exploitation, base scores, remediation plans and due dates |
| Remediation | Change status, add investigation notes, edit findings with reasons, and retain history |
| Risk acceptance | Admin-only acceptance and reopening of accepted risks, with mandatory justification |
| Management reports | Owner-based exposure summary, overdue counts, resolution and acceptance metrics, printable report |
| Data exchange | Transactional CSV imports with deduplication and export with spreadsheet formula protection |
| Administration | Role-based authorization, user provisioning, session authentication, audit log |

## Architecture

```mermaid
flowchart LR
    A[Authorized assessment results] --> B[CSV import or manual entry]
    B --> C[Validation and deduplication]
    D[Asset inventory] --> E[Risk calculation]
    C --> F[(SQLite register)]
    F --> E
    E --> G[Prioritized queue]
    G --> H[Remediation and decisions]
    H --> F
    H --> I[Finding history]
    F --> J[Management reports]
    K[Browser] --> L[Session, CSRF and role checks]
    L --> B
    L --> H
    L --> J
    L --> M[Audit trail]
```

## Quick start

Requirements: Python 3.10 or later, modern browser. No pip dependencies. Run from the repository directory:

```bash
python3 -m cyberrisk init --username admin
python3 -m cyberrisk serve
```

On Windows, use `py -3` instead of `python3` when necessary.

Choose a strong password of 12–128 characters at initialization; there is no default password. Open **http://127.0.0.1:8090** and sign in. Select **Load sample data** to populate four fictitious assets and seven synthetic findings. Clicking it again will not duplicate those records.

The database persists in `data/cyberrisk.db` and is excluded from version control. To choose another port:

```bash
python3 -m cyberrisk serve --port 8091
```

## Practical workflow

1. Register an authorized asset, its owner, business criticality (1–5), and exposure.
2. Register findings from a trusted assessment or upload a CSV containing results. This application does not scan networks or discover vulnerabilities itself.
3. Supply a source-assessed base score, exploitation flag, reference and supporting evidence. The system calculates a contextual priority.
4. Assign findings to a team/person and select a due date. Default due dates are set on creation, based on risk tier.
5. Move findings from open to in progress, then resolved after independent remediation verification. Add reasons and notes.
6. Admins may accept residual risks or reopen accepted risks. Acceptance records a decision, not proof that the vulnerability is fixed.
7. Use Reports to review the current risk posture by business owner, print the report, or export records to CSV.

## Contextual prioritization

This project uses a transparent illustrative policy, **not the official CVSS formula**:

```text
risk = min(10, 0.6 × base_score
               + 0.6 × asset_criticality
               + 0.5 × internet_exposed
               + 0.5 × exploitation_reported)
```

Input base score: 0–10; asset criticality: 1–5; exposure and exploitation flags: 0 or 1. Values are rounded to one decimal for display and prioritization.

| Risk score | Priority | Default remediation due |
|---|---|---|
| 9–10 | Critical | 7 days |
| 7–8.9 | High | 30 days |
| 4–6.9 | Medium | 60 days |
| Below 4 | Low | 90 days |

Example: base 9.8, criticality 5, internet exposed and known exploitation reported yields risk 9.9. The risk is recalculated after edits to the asset or finding; an existing due date is not automatically reset. Accepted records remain accepted until an administrator reopens them, even if context changes. The owner report compares resolution history against current due dates and is not immutable historical SLA evidence.

## CSV import

Open Import & export. Register listed assets first (or load sample data). Import `examples/findings.csv` for a synthetic example. Required header:

```csv
asset,reference,title,base_score,exploited,evidence,remediation,assignee,due
demo-internal,DEMO-IMPORT-01,Unmaintained package,7.5,false,Synthetic test record,Review approved updates,Platform,
```

- Asset names are matched case-insensitively.
- The pair of asset and reference is unique. Existing findings are skipped, not overwritten.
- Blank due dates use the default policy; explicit dates use YYYY-MM-DD.
- Invalid rows reject the entire import. Max 500 rows and request body of 256 KiB.
- Export includes all findings, including resolved and accepted. Formula-like text cells are prefixed to prevent accidental execution in spreadsheet software.

## Roles

| Capability | Admin | Analyst | Viewer |
|---|---|---|---|
| View inventory, register, reports/export | Yes | Yes | Yes |
| Create/edit assets and findings, import CSV, add notes | Yes | Yes | No |
| Mark open/in progress/resolved | Yes | Yes | No |
| Accept/reopen/edit accepted findings | Yes | No | No |
| Provision users and access audit log | Yes | No | No |

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests cover real HTTP requests, persistent data, authorization, CSRF, local-origin protections, invalid scores, priority calculations, asset updates, finding workflow, audit, acceptance, import rollback/deduplication, CSV export and report consistency.

## Security and limitations

CyberRisk binds to `127.0.0.1` only, uses HTTP, and rejects non-loopback Host and cross-origin requests. Passwords use salted PBKDF2-SHA256 (600,000 iterations), session identifiers are hashed, and browser cookies use HttpOnly/SameSite. Failed login attempts are rate-limited. SQL queries use parameters, and the UI inserts user-supplied text into text nodes rather than HTML.

This is a functional **local portfolio/lab release**, not a production-ready enterprise vulnerability platform. Do not expose it to other hosts or the Internet. It has no live CVE feed or active scanner, no MFA/SSO, no automated remediation or notifications, no immutable history, no tenant isolation, and no audited enterprise deployment. It has not undergone independent penetration testing, browser acceptance testing, or performance testing. Users who can read the register can export it. A person with access to the local SQLite file can inspect and change data. Production deployment requires TLS, hardened server, access lifecycle management, secrets management, backup/retention and independent security review. Use authorized assessment results only.

## العربية

CyberRisk منصة لإدارة الأصول والثغرات والمخاطر، تتيح تسجيل النتائج من مصادر تقييم مصرح بها، وترتيب أولويات المعالجة بحسب أهمية الأصول، وتحديد المسؤول والمواعيد، ومتابعة حالة الإصلاح وقبول المخاطر بصلاحية المسؤول.

يمكن تشغيلها محليًا باستخدام Python دون حزم خارجية، وتجربة بيانات اصطناعية أو استيراد ملفات CSV. النظام لا يفحص الشبكات بنفسه ولا يدّعي كشف ثغرات فعلية. معادلة الأولوية خاصة بالمشروع وليست معيار CVSS الرسمي.

Portfolio maintainer: **Eng-Ali-Sewar-CYS**
