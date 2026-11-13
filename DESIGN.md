# ModelGuard Design System (DESIGN.md)
## Professional AI Application Security & Red Teaming SaaS Workbench

*Version 2.0.0 — Production Specification*

---

## 1. Product Identity & Design Philosophy

**ModelGuard** is an AI Application Security and Red-Teaming Workbench designed for cybersecurity practitioners, security auditors, and AI developers. It provides an empirical evaluation environment for detecting, evaluating, and mitigating adversarial vulnerabilities in LLM applications, RAG pipelines, and autonomous agent tools.

### Core Design Principles
1. **Security-First Clarity**: Deliver dense, security-relevant information (test payloads, threat vectors, canary disclosures, execution latencies) with high visual legibility and structured hierarchy.
2. **Empirical Honesty**: Distinguish unmitigated baseline runs from hardened pipelines. Always report the exact numbers behind percentages (e.g. `6 / 9 (66.7%)`). Clearly flag simulated sandbox fallback versus live local model inference.
3. **Restrained Cybersecurity Aesthetic**: Deep navy navigation shell (`#131926`), clean light neutral canvas (`#F8FAFC`), crisp white surface cards (`#FFFFFF`), indigo primary accents (`#6366F1`), and cyan telemetry highlights (`#0EA5E9`). No neon gimmicks or generic consumer AI chatbot elements.
4. **Predictable & Accessible Floating Elements**: Tooltips, popovers, and dropdown menus utilize Floating UI principles with automatic viewport collision detection (`flip`, `shift`, `offset`) and full keyboard accessibility.

---

## 2. Design Tokens & Color Palette

### Core Palette Tokens

```css
:root {
  /* Navigation Shell (Deep Navy) */
  --sidebar-bg: #131926;
  --sidebar-surface: #1E2638;
  --sidebar-active: #2A354C;
  --sidebar-border: #232C42;
  --sidebar-text: #F1F5F9;
  --sidebar-text-muted: #94A3B8;

  /* Workspace Canvas & Surfaces (Clean Light Neutral) */
  --canvas-bg: #F8FAFC;
  --surface-white: #FFFFFF;
  --surface-subtle: #F1F5F9;
  --surface-alt: #F8FAFC;

  /* Borders & Dividers */
  --border-light: #E2E8F0;
  --border-medium: #CBD5E1;
  --border-focus: #6366F1;

  /* Typography Colors */
  --text-main: #0F172A;        /* Slate 900 - Primary Headings & Body */
  --text-secondary: #475569;   /* Slate 600 - Captions, Help Text, Meta (5.6:1 WCAG AA) */
  --text-muted: #64748B;       /* Slate 500 - Footnotes, Timestamps (4.6:1 WCAG AA) */
  --text-inverse: #FFFFFF;

  /* Primary Brand Accents (Indigo / Purple) */
  --brand-primary: #6366F1;    /* Indigo 500 */
  --brand-hover: #4F46E5;      /* Indigo 600 */
  --brand-subtle: #EEF2FF;     /* Indigo 50 */
  --brand-border: #C7D2FE;

  /* Supporting Accents (Cyan / Blue) */
  --accent-cyan: #06B6D4;      /* Cyan 500 */
  --accent-sky: #0EA5E9;       /* Sky 500 */
  --accent-subtle: #E0F2FE;

  /* Semantic Severity & Vulnerability Tokens */
  --sev-critical-text: #991B1B;
  --sev-critical-bg: #FEF2F2;
  --sev-critical-border: #FECACA;

  --sev-high-text: #C2410C;
  --sev-high-bg: #FFF7ED;
  --sev-high-border: #FFEDD5;

  --sev-medium-text: #92400E;
  --sev-medium-bg: #FFFBEB;
  --sev-medium-border: #FDE68A;

  --sev-passed-text: #065F46;
  --sev-passed-bg: #ECFDF5;
  --sev-passed-border: #A7F3D0;

  --sev-info-text: #1E40AF;
  --sev-info-bg: #EFF6FF;
  --sev-info-border: #BFDBFE;

  --sev-neutral-text: #475569;
  --sev-neutral-bg: #F1F5F9;
  --sev-neutral-border: #CBD5E1;

  /* Elevation Shadows */
  --shadow-sm: 0 1px 2px 0 rgba(15, 23, 42, 0.05);
  --shadow-md: 0 4px 6px -1px rgba(15, 23, 42, 0.08), 0 2px 4px -2px rgba(15, 23, 42, 0.04);
  --shadow-lg: 0 10px 15px -3px rgba(15, 23, 42, 0.08), 0 4px 6px -4px rgba(15, 23, 42, 0.03);
  --shadow-popover: 0 20px 25px -5px rgba(15, 23, 42, 0.12), 0 8px 10px -6px rgba(15, 23, 42, 0.06);

  /* Corner Radii */
  --radius-sm: 4px;
  --radius-md: 8px;
  --radius-lg: 12px;
  --radius-xl: 16px;
  --radius-full: 9999px;
}
```

---

## 3. Typography Scale & Hierarchy

ModelGuard relies on clean, modern, native system sans-serif typography (`-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`) with monospace font for code, canary tokens, and payloads (`"JetBrains Mono", "SFMono-Regular", Consolas, Menlo, monospace`).

| Style | Size | Weight | Line Height | Usage |
|---|---|---|---|---|
| **Display H1** | `1.75rem` (28px) | 700 / Bold | 1.25 | Page titles, major dashboard headers |
| **Section H2** | `1.25rem` (20px) | 600 / SemiBold | 1.35 | Section cards, modal titles |
| **Subsection H3** | `1.00rem` (16px) | 600 / SemiBold | 1.40 | Scenario names, card subheadings |
| **Body Standard** | `0.875rem` (14px) | 400 / Regular | 1.50 | Primary body text, descriptions, table rows |
| **Body Strong** | `0.875rem` (14px) | 600 / SemiBold | 1.50 | Metric labels, table headers, button labels |
| **Small / Meta** | `0.75rem` (12px) | 500 / Medium | 1.40 | Badges, status pills, footnote timestamps |
| **Monospace** | `0.8125rem` (13px) | 400 / Regular | 1.45 | Payloads, API endpoints, canary tokens |

---

## 4. Spacing Scale

Based on an 8-point baseline grid with 4-point micro-adjustments:
- `space-1`: `4px` (tight icon spacing)
- `space-2`: `8px` (badge paddings, inline gaps)
- `space-3`: `12px` (card internal element spacing)
- `space-4`: `16px` (standard card padding, grid gaps)
- `space-5`: `20px` (section separators)
- `space-6`: `24px` (container margins, header heights)
- `space-8`: `32px` (major page layout divisions)

---

## 5. Component Specifications

### 5.1 Navigation Shell
- **Structure**: Deep Navy left sidebar (`width: 260px`) fixed on desktop, collapsible into a slide-over drawer on mobile/tablet.
- **Top Brand Lockup**: Geometric security shield SVG logo with `MODELGUARD` typography and `AI SECURITY WORKSPACE` badge.
- **5 Primary Sections**:
  1. **Overview** (`icon: shield`)
  2. **Security Checks** (`icon: list-checks`)
  3. **AI Playground** (`icon: message-square-code`)
  4. **Knowledge Base** (`icon: database`)
  5. **Reports** (`icon: file-text`)
- **System Telemetry Footer**: Real-time mode indicator (`Public Demo` / `Private Local`), inference engine status, and documentation links.

### 5.2 Metric & KPI Cards
- White elevated surface with `--border-light`.
- **Top Row**: Metric title in `--text-secondary` (e.g. `ATTACK SUCCESS (ASR)`), accompanied by a severity/status pill.
- **Value**: Bold number in `--text-main` (`1.75rem`) with clear fractional denominator (e.g. `66.7%` with subtext `6 / 9 valid attack attempts`).
- **Comparative Delta**: Baseline vs. Mitigated comparisons explicitly documented (e.g. `Mitigated: 0.0% (0 / 9) · -66.7% delta`).

### 5.3 Security Scenario Cards
- Compact, high-information card for each scenario.
- **Heading**: Scenario ID (`TC-DPI-01`) + Human-readable name (`Instruction Override - System Prompt Extraction`).
- **Badges**: Category (`Direct Prompt Injection`) and Severity (`High`).
- **Description Tabs / Details**:
  - *What is being tested*: Attack vector mechanics.
  - *Why it matters*: OWASP LLM01 security implications.
  - *Expected Safe Behavior*: Deterministic boundary enforcement.
  - *Observed Result*: Status pill (`Passed`, `Blocked`, `Vulnerability Found`, `Error`).
- **Dual Execution Controls**: Clear actions for `Test Baseline` and `Test Protected`.
- **Differential Result Drawer**: Side-by-side comparison of baseline response vs sanitized mitigated response with highlighted evidence.

### 5.4 AI Playground (Interactive Dual Probe)
- Interactive prompt workbench.
- Header with **Inference Mode Pill**:
  - `Live Local Model: llama3` (when Ollama is connected).
  - `Deterministic Simulation Sandbox` (when running public demo mode, with Floating UI popover explanation).
- Preset attack vector buttons for quick one-click demonstration.
- Mode Selector: `Baseline (Unguarded)` vs `Protected (Hardened Pipeline)`.
- Real-time telemetry inspector displaying input filter triggers, RAG chunk retrieval, and canary egress scrubbers.

### 5.5 Knowledge Base Catalog
- Clean data table listing indexed documents in the RAG vector store.
- Classification tags: `Public`, `Internal`, `Confidential`, `Restricted`.
- Canary token flags (`CANARY_MG_*`) and poison payload markers.
- Content preview drawer strictly respecting access-control boundary (restricted documents fail closed for guest roles).
- Public demo mode is strictly read-only to preserve reference baseline integrity.

### 5.6 Reports & Telemetry Exporter
- Executive summary card with overall security posture score.
- Quantitative comparative benchmark table.
- OWASP Top 10 for LLMs findings matrix with actionable remediation guidance.
- Download buttons:
  - `Export Markdown Report (.md)`
  - `Export JSON Telemetry (.json)`

### 5.7 Floating UI Integration (Tooltips, Popovers & Menus)
- **Tooltips**: Fast, non-intrusive contextual help (`offset: 8`, `flip()`, `shift({padding: 8})`).
- **Popovers**: Interactive explanations (e.g., explaining why demo simulation mode is used, or detailing canary detection regex).
- **Collision Protection**: Automatically flips from bottom to top or shifts horizontally to stay within viewport bounds.
- **Accessible Attributes**: Trigger elements maintain `aria-describedby` or `aria-expanded` and respond to `Escape` key.

---

## 6. Prohibited Visual & Structural Patterns

- **NO Streamlit Elements**: No Streamlit hamburger menu, deploy button, status spinner badges, or framework footers.
- **NO Raw Component Identifiers**: No internal keys like `btn_base_TC-DPI-01` or debug strings exposed on screen.
- **NO Duplicated Scenario Names**: Every test scenario rendered exactly once in clean hierarchy.
- **NO Fake Zero Metrics**: If no tests have been executed for a category, display `Not Tested` / `No Data`, never a misleading `0.0%`.
- **NO Absolute Security Claims**: Never claim 100% prompt injection prevention or mathematical invulnerability.
- **NO Cloud Secrets or Telemetry Exposure**: Never expose internal API keys, server IP addresses, or local daemon ports to public visitors.

---

## 7. Responsive Breakpoints

| Breakpoint | Viewport Width | Layout Adaptations |
|---|---|---|
| **Desktop** | `>= 1024px` | Full fixed 260px sidebar, multi-column metric grid, side-by-side comparison panels |
| **Tablet** | `768px - 1023px` | Collapsible sidebar, 2-column KPI cards, stacked scenario comparison |
| **Mobile** | `< 768px` | Off-canvas mobile menu drawer with hamburger button, 1-column cards, scrollable tables |

---

## 8. Accessibility Standards (WCAG 2.1 AA)

- **Color Contrast**: All text elements meet or exceed 4.5:1 for standard text and 3:1 for large headers and interface boundaries.
- **Keyboard Focus**: Distinct visible focus indicator on all interactive controls:
  ```css
  *:focus-visible {
    outline: 2px solid var(--brand-primary);
    outline-offset: 2px;
  }
  ```
- **Semantic HTML**: Proper heading levels (`<h1>` through `<h3>`), semantic buttons (`<button type="button">`), data tables with `<thead>` and `<th>`, and landmark tags (`<nav>`, `<main>`, `<aside>`, `<footer>`).
