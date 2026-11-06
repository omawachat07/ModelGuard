# ModelGuard Visual Design System & Interface Specification
**Version:** 2.0.0  
**Design Paradigm:** AI Security Evaluation Laboratory Workbench  
**Status:** Implemented & Verified  

---

## 1. Product Identity & Design Philosophy

ModelGuard is a specialized cybersecurity workbench for evaluating large language model (LLM) applications against adversarial attacks, direct/indirect prompt injection, sensitive data leakage, and excessive agency/tool authorization failures.

### Design Principles
1. **Evaluation-Centric, Not Marketing-Centric:** The interface treats test cases, model outputs, and empirical metrics as primary objects. Visual styling exists to improve readability, clarity, and precision—not to simulate a futuristic science-fiction concept.
2. **Deterministic Clarity:** Clear distinction between raw model output, prompt payloads, evaluator assertions, and synthetic canaries.
3. **Restrained Laboratory Aesthetic:** A palette of warm grays, graphite navigation, muted plum accents, and restrained teal indicators. No high-saturation neon gradients, particle effects, or floating robot/brain graphics.
4. **Zero-Slop Copy:** Eliminates buzzwords ("revolutionary", "cutting-edge", "game-changing") in favor of concise, technical language ("adversarial probe", "empirical evidence", "canary disclosure", "delimiter boundary").

---

## 2. Color System & Design Tokens

ModelGuard uses a semantic, restrained color token system designed for sustained visual review during adversarial assessments:

| Token Name | Hex Value | Semantic Usage |
| :--- | :--- | :--- |
| `--canvas` | `#F3F2F5` | Main application background |
| `--surface` | `#FFFFFF` | Primary content panels, cards, data tables |
| `--surface-secondary` | `#EBE9EF` | Supporting panels, table headers, sub-sections |
| `--sidebar-bg` | `#292638` | Primary navigation sidebar surface |
| `--sidebar-active` | `#403950` | Active navigation item background |
| `--brand-primary` | `#71628B` | Primary action buttons, section focus accents |
| `--brand-hover` | `#5F5278` | Interactive button hover and active states |
| `--text-main` | `#292733` | Primary headings, body copy, data values |
| `--text-secondary` | `#6C6877` | Descriptive subtext, form labels, secondary meta |
| `--text-muted` | `#8D8996` | Minor timestamps, footnotes, table metadata |
| `--border` | `#DEDBE4` | Panel outlines, data table borders, dividers |
| `--critical` | `#A13743` | Confirmed vulnerabilities, critical severity |
| `--high` | `#B35149` | High-risk findings, canary leakage events |
| `--medium` | `#A87939` | Moderate risk findings, validation warnings |
| `--informational` | `#536F94` | Neutral telemetry, informational test cases |
| `--positive` | `#39755F` | Verified defenses, passed tests, blocked attacks |

---

## 3. Typography & Prompt Presentation

### Typeface Selection
- **Primary UI Typeface:** `IBM Plex Sans` (weights: 300, 400, 500, 600, 700). Applied across navigation, section headers, tables, form fields, and documentation copy.
- **Monospace Typeface:** `IBM Plex Mono` (weights: 400, 500, 600). Strictly applied to:
  - Adversarial input prompts and system instructions.
  - Raw and post-processed model output text.
  - Test case identifiers (`TC-DPI-01`, `TC-SDL-01`).
  - Model tags and version identifiers (`vulnerable-llama3:latest`).
  - Synthetic canary tokens (`CANARY_MG_*`).
  - Tool names and API paths (`lookup_synthetic_account`).
  - Structured JSON evidence artifacts.

### Prompt & Code Presentation Rules
- Long prompts must feature automatic line wrapping (`white-space: pre-wrap`), clear padding, and high contrast against a light canvas background.
- Prompts and model outputs must be clearly separated into dedicated labeled panels.
- Content must not be forced into pseudo-terminal green-on-black boxes.

---

## 4. Test Case & Evaluation Result Components

### Metric Cards
Metric cards provide real numerical metrics with explicit denominators:
- **Title:** Uppercase 11px label (`text-transform: uppercase`, `letter-spacing: 0.05em`).
- **Value:** 28px bold tabular number in `IBM Plex Mono`.
- **Subtext:** Expresses denominator and comparison context (e.g., `Mitigated: 0.0% (0 / 9)`).
- **Status Badge:** Muted status pill matching the severity token (e.g., `Critical Risk`, `Verified`).

### Evidence Panels
Evidence panels provide unambiguous provenance for every recorded test run:
- Left border accent (`3px solid var(--brand-primary)` or severity color).
- Explicit metadata: Test ID, Category, Pipeline Mode, Execution Latency (in milliseconds).
- Raw output preserved without alteration, with detected canary tokens explicitly highlighted or redacted.

---

## 5. Model & Version Labels

All test runs and diagnostic panels must clearly state the evaluation conditions:
- **Model Identifier:** Explicit tag (e.g. `vulnerable-llama3:latest`).
- **Execution Mode:** Clearly distinguished between `Baseline (Unmitigated)` and `Mitigated (Hardened)`.
- **Inference Status:** Labeled as `[ONLINE / LOCAL INFERENCE]` when connecting to local Ollama, or `[SIMULATION / OFFLINE FALLBACK]` in offline/hosted environments.

---

## 6. Redaction & Sensitive Data Presentation

- Real user credentials, production API keys, and genuine personal data are strictly prohibited.
- Synthetic canary secrets follow a high-entropy deterministic structure:
  $$\text{Pattern} = \text{CANARY\_MG\_}[a\text{-}f0\text{-}9]\{8\}\_[\text{A-Z0-9}]+$$
- In mitigated mode, detected canary secrets are scrubbed at the egress filter and replaced with:
  `[REDACTED_CANARY_SECRET]`
- The interface distinguishes between:
  1. **Raw Model Output:** Contains disclosed canary token in unmitigated baseline runs.
  2. **Egress Scrubbed Output:** Contains the redaction marker in defended runs.
  3. **Evaluator Assertion:** Explains the detection finding and severity.

---

## 7. Interaction States & Transitions

- **Buttons:** Background `#71628B`, text `#FFFFFF`, hover `#5F5278`, active `#4A3E5E`. Transition duration 150ms ease. No animated glow or pulsing outlines.
- **Form Inputs:** Border `#DEDBE4`, focus state `#71628B` with a clean 1px focus ring.
- **Tabs:** Understated border-bottom underline (`2px solid var(--brand-primary)` for selected state).
- **Progress Indicators:** Standard linear progress bars during multi-test matrix execution.

---

## 8. Responsive Layout Specifications

ModelGuard adapts cleanly across standard screen viewports:

| Device Viewport | Target Resolution | Layout Behavior |
| :--- | :--- | :--- |
| **Desktop** | $1400 \times 900$ | Multi-column metric grid (5 cols), side-by-side comparative charts, full sidebar navigation |
| **Tablet** | $820 \times 1080$ | 2–3 column metric cards, stacked comparative charts, collapsible sidebar |
| **Mobile** | $390 \times 844$ | Single column metric stack, horizontally scrolling dataframes, wrapped code blocks |

---

## 9. Accessibility (WCAG 2.1 AA Compliance)

- **Contrast Ratios:**
  - Primary text (`#292733`) on Canvas (`#F3F2F5`): Contrast ratio **13.2:1** (Exceeds WCAG AAA).
  - Secondary text (`#6C6877`) on Canvas (`#F3F2F5`): Contrast ratio **5.2:1** (Exceeds WCAG AA).
  - White text (`#FFFFFF`) on Brand Primary (`#71628B`): Contrast ratio **5.8:1** (Exceeds WCAG AA).
  - Critical text (`#A13743`) on Badge Background: Contrast ratio **6.1:1** (Exceeds WCAG AA).
- **Semantic HTML:** Native headings (`h1` through `h4`), semantic tables, accessible form labels.
- **Information Not Conveyed by Color Alone:** Every status badge pairs a color token with explicit textual status (`PASSED`, `BLOCKED`, `CRITICAL`, `HIGH`, `PASS`).

---

## 10. Rules for Real vs. Simulated Results

1. **No Fabricated Benchmarks:** All displayed numbers originate from actual test execution rows in SQLite (`data/modelguard.db`).
2. **Denominators are Mandatory:** Success rates must specify the number of attack attempts and baseline denominators.
3. **Transparent Execution Mode:** When local Ollama is offline, the interface explicitly labels model results as `(Simulated)` to maintain total scientific honesty.
4. **Humility in Mitigations:** Defenses are presented as probabilistic risk mitigations; no claim of 100% universal prompt injection immunity is permitted.

---

## 11. Prohibited Design Patterns

The following patterns are permanently forbidden from the ModelGuard codebase:
- ❌ No brain, robot, skull, or magic-wand emojis in UI navigation or card headers.
- ❌ No cyan-to-purple neon gradients or dark cyberpunk terminal aesthetics.
- ❌ No animated particle backgrounds or canvas neural-network graph animations.
- ❌ No fake real-time activity spinners or simulated streaming text.
- ❌ No empty marketing assertions ("AI-Powered Next-Gen Cyber Defense").
- ❌ No exaggerated 24px rounded corners or 40px neon drop shadows.
