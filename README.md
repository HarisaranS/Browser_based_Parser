# Zerotrace

**BlackPerl / PWNDORA Insight** — a client-side digital forensics workbench for Windows artifact triage, timeline analysis, MITRE ATT&CK mapping, and image steganography analysis.

All parsing runs in the browser. No evidence leaves the machine.

## Live production

**Production URL:** [https://zerotrace-six.vercel.app](https://zerotrace-six.vercel.app)

Zerotrace is highly suitable for production-grade forensic triage:

- Fully static SPA deploy (Vercel) — no backend to operate or patch  
- Evidence never leaves the analyst workstation (browser-only crypto + parsers)  
- Typed TypeScript build with Web Workers and WASM for heavy EVTX workloads  
- Formal PDF / JSON / CSV / Markdown export ready for case handoff  

## Features

| Area | What it does |
|------|----------------|
| **Evidence Intake** | Drag-and-drop ingestion of LNK, EVTX, registry hive, Prefetch (`.pf`), and images (PNG / JPEG / BMP / GIF). SHA-256, magic-byte detection, Shannon entropy. |
| **Dashboard / Case Overview** | Case metadata, severity counts, MITRE coverage, and investigation progress checklist. |
| **Timeline** | Chronological grouping of findings with filters, entity highlight, analyst notes, and Map MITRE. |
| **Findings Matrix** | Sortable/filterable indicator table with detail popup, notes, and MITRE tagging. |
| **Steganography** | Format-aware image steganalysis — LSB trust, entropy, metadata/chunks, risk score. Findings feed the case store. Formal PDF print matches Evidence Export. |
| **Entity Correlation** | Cross-artifact entity linking (hosts, IPs, paths, processes, users, hashes). |
| **Analyst Workspace** | Per-record triage notes and MITRE ATT&CK tag management. |
| **Evidence Export** | JSON package, CSV sheet, Markdown narrative, and formal printable PDF report (BlackPerl branded). |

### Artifact parsers

- **LNK** — target path, working directory, arguments, MAC, volume serial, timestamps  
- **EVTX** — WebAssembly parser; logon (4624/4625), process create (4688), scheduled tasks (4698), services (7045), account create (4720), Sysmon  
- **Registry** — binary hive parsing with persistence-path heuristics  
- **Prefetch** — executable name, run count, run timestamps, referenced files, volume info  
- **Images** — EXIF/PNG chunks, LSB / chi-squared / entropy, appended-data detection, risk assessment  

## Stack

- React 19 + TypeScript + Vite 8  
- Tailwind CSS v4 + Zustand  
- WebAssembly EVTX (`wasm-evtx`)  
- Web Workers for non-blocking parse jobs  

## Quick start

```bash
# Requires Node 20+ (pnpm recommended)
pnpm install
pnpm dev
```

Open [http://localhost:5173](http://localhost:5173).

```bash
pnpm build      # typecheck + production bundle
pnpm preview    # serve dist/
pnpm test       # vitest
pnpm lint       # oxlint
```

## Project layout

```
src/
  pages/           # Dashboard, War Room, Intake, Timeline, Findings, Stego, Correlation, Workspace, Export
  parsers/         # LNK, EVTX, registry, prefetch, stegano helpers
  stegno/          # Full steganography analyzer suite (UI + LSB/enterprise utils)
  store/           # Zustand case / findings / MITRE state
  workers/         # parserWorker.ts
  wasm-evtx/       # EVTX WASM bindings
  data/mitre.ts    # ATT&CK technique catalog
  utils/           # ByteReader, correlation, forensic helpers (SHA-256, entropy, MITRE normalize)
```

## Privacy & limits

- **100% client-side** — files are read and hashed in-browser; nothing is uploaded to a server by this app.  
- Practical intake caps apply in Evidence Intake (per-file / total size) to keep the tab responsive.  
- EVTX and large hives are CPU-heavy; parsing runs in a worker with a timeout.
