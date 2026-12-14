# Sentinel — AI-Powered Cybersecurity Platform

Sentinel is a unified application security ecosystem combining **Sentinel Web** (cloud/self-hosted platform for teams and GitHub pull request reviews) and **Sentinel Desktop** (local-first Tauri v2 + native Rust desktop application).

## Monorepo Architecture

```
packages/
  types/          Shared TypeScript domain schemas, findings, severities, RBAC, and plan limits
  design-system/  Shared CSS tokens (Light primary + Dark theme) and developer-first UI components
  scanner/        Multi-language SAST, Shannon-entropy secret scanner (with redaction), dependency CVE analyzer, config auditor, authorized web assessment, SARIF 2.1.0 export
  ai/             Multi-provider AI abstraction (OpenAI, Anthropic, Ollama, OpenAI-compatible), PR review engine, AI Security Assistant, Sentinel Fix patch validator
apps/
  api/            Express + Node SQLite backend (versioned migrations, scrypt auth, RBAC, AES-256-GCM secret encryption, GitHub OAuth & HMAC webhooks, background scan worker, PDF/SARIF reports)
  web/            Sentinel Web React application (10-section navigation, CodeRabbit-inspired PR diff & inline comment UI, AI Assistant drawer)
  desktop/        Sentinel Desktop Tauri v2 + native Rust local scanner & 4-pane IDE workspace
  marketing/      Public-facing Sentinel marketing site, desktop download, docs, and pricing
```

## Quick Start

```bash
# Install all workspace dependencies
pnpm install

# Run all automated tests (scanner, AI, API end-to-end)
pnpm test

# Run Rust native desktop scanner tests
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml

# Start API server (http://localhost:4000)
pnpm dev:api

# Start Sentinel Web (http://localhost:5173)
pnpm dev:web

# Start Marketing Website (http://localhost:5174)
pnpm dev:marketing

# Start Sentinel Desktop (Tauri + Rust)
pnpm --filter @sentinel/desktop tauri:dev
```
