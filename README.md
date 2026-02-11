# React Code Review Guide

A comprehensive, agent-consumable guide for analyzing React codebases with a focus on **security vulnerabilities** and **performance optimization**.

## Purpose

This guide is designed to be provided to an AI coding agent so it can systematically review any React project and produce a structured findings report with severity levels and actionable fix suggestions.

## Contents

| File | Description |
|------|-------------|
| [`REACT_CODE_REVIEW_GUIDE.md`](./REACT_CODE_REVIEW_GUIDE.md) | The main guide — security checklist, optimization checklist, detection heuristics, and agent output format |

## How to Use

1. **Copy** the contents of `REACT_CODE_REVIEW_GUIDE.md`.
2. **Provide** it to your AI coding agent as context/system instructions.
3. **Point** the agent at your React codebase or paste specific files.
4. **Receive** a structured JSON report (see Part 3 of the guide) with findings categorized by severity.

### Example Prompt for Your Agent

```
You are a React code review agent. Follow the instructions in the attached
REACT_CODE_REVIEW_GUIDE.md to analyze the following codebase. Produce a full
JSON report covering all security and optimization findings.

[paste your code or provide repo path here]
```

## What the Guide Covers

### 🔒 Security (8 Sections)
- XSS Prevention (dangerouslySetInnerHTML, href injection)
- Dependency Security (npm audit, pinned versions)
- Authentication & Authorization (token storage, CSRF)
- Sensitive Data Exposure (hardcoded secrets, console logs)
- Third-Party Script Safety (eval, SRI, iframe sandboxing)
- Content Security Policy (CSP directives)
- API Security (HTTPS, CORS, GraphQL introspection)
- State Management Security (persisted tokens, DevTools)

### ⚡ Performance (9 Sections)
- Rendering Optimization (memo, useMemo, useCallback)
- Component Architecture (state co-location, context splitting)
- Code Splitting & Lazy Loading (React.lazy, Suspense)
- Bundle Size (tree shaking, import optimization)
- Image & Asset Optimization (WebP/AVIF, lazy loading, CLS)
- Network & Data Fetching (waterfall prevention, caching)
- List & Table Rendering (virtualization, stable keys)
- Memory Leaks (useEffect cleanup, AbortController)
- Web Vitals (LCP, INP, CLS monitoring)

## Severity Levels

| Level | Meaning |
|-------|---------|
| 🔴 Critical | Actively exploitable or severe regression |
| 🟠 High | Weakness causing noticeable UX impact |
| 🟡 Medium | Defense-in-depth / moderate improvement |
| 🔵 Low | Best practice recommendation |

## License

MIT
