# KIMI: An Autonomous Organizational Cyber Immune System

*(formerly: Autonomous Software Supply Chain Security & Self-Healing SBOM Intelligence Platform)*

## Overview

KIMI is an autonomous, multi-agent AI platform that continuously secures software supply chains — not as a CVE scanner that occasionally patches code, but as an **organizational cyber immune system** that senses, simulates, validates, and remembers across every repository it touches.

It monitors Git repositories, generates Software Bills of Materials (SBOMs), identifies vulnerable and malicious dependencies, evaluates real-world exploitability, autonomously generates and evaluates multiple candidate patches, tests them inside a simulated digital twin of the application, and prepares production-ready pull requests with full audit trails.

Unlike traditional vulnerability scanners that only list CVEs, KIMI reasons about whether a vulnerability actually affects the application, simulates how an attacker would exploit it, chooses the optimal fix among competing candidates, and — critically — **remembers every incident, patch, and rollback across the entire organization** so that future decisions get smarter over time.

## Problem Statement

Modern applications depend on hundreds or thousands of third-party libraries. Current security tools generate overwhelming numbers of vulnerability alerts, many of which are not exploitable, and they treat every scan as if it were the first one ever run.

Security teams spend days:
- identifying real risk versus noise
- updating packages and testing compatibility
- reviewing licenses
- preparing pull requests
- repeating this from scratch the next time a similar issue appears — because nothing was learned last time

Meanwhile, the threat surface itself has moved past CVEs alone. Modern supply chain risk includes malicious packages, poisoned AI-generated code, compromised GitHub Actions, malicious containers, compromised LLM-generated dependencies, signed-but-malicious releases, MCP server compromise, and AI-agent supply chain attacks. A 2023-style scanner does not see any of this.

KIMI automates the entire lifecycle — detection, simulation, patching, validation, deployment, and organizational learning.

## Solution

KIMI consists of specialized autonomous AI agents coordinated by an orchestration engine, backed by two persistent knowledge graphs — an **Organizational Security Knowledge Graph** (what happened, and why) and a **Threat Intelligence Graph** (who and what is dangerous, and how they're connected).

Whenever a repository changes — or on a scheduled scan — the platform:

1. scans source code and builds the dependency graph
2. generates the SBOM
3. fetches CVEs *and* broader threat intelligence (malicious packages, typosquats, compromised maintainers, poisoned artifacts)
4. determines exploitability via reachability analysis
5. generates **multiple candidate patches** and scores them
6. spins up a **digital twin** of the repository and simulates deployment, chaos, performance, and exploit conditions against each candidate
7. runs a **Monte Carlo attack simulation** to estimate breach probability before and after each candidate
8. selects the optimal patch
9. opens a pull request with a full security report
10. after deployment, a **Runtime Observation Agent** watches production and feeds outcomes back into the knowledge graph, so the organization never repeats the same mistake twice

Human approval is required only for critical production deployments.

## Multi-Agent Architecture

```
                    GitHub Repository
                           │
                           ▼
               Repository Scanner Agent
                           │
                           ▼
               Dependency Analyzer Agent
                           │
                           ▼
                 SBOM Generator Agent
                           │
                           ▼
            Vulnerability Intelligence Agent  ◄──►  Threat Intelligence Graph
                           │
                           ▼
              Reachability Analysis Agent
                           │
                           ▼
                 Risk Assessment Agent  ◄──►  Organizational Security Knowledge Graph
                           │
                           ▼
                Patch Generator Agent
                     (multi-candidate)
                           │
                           ▼
                 Digital Twin Agent
        (simulate deploy → chaos → perf → exploit)
                           │
                           ▼
              Security Simulation Agent
           (Monte Carlo breach probability)
                           │
                           ▼
                 QA Validation Agent
                           │
                           ▼
               Security Auditor Agent
                           │
                           ▼
                 Release Manager Agent
                           │
                           ▼
                GitHub Pull Request Agent
                           │
                           ▼
                  Security Dashboard
                           │
                           ▼
              Runtime Observation Agent  ──► feeds back into
                                              Knowledge Graph
```

## Agents

### 1. Repository Scanner Agent
Clone repositories, monitor commits, detect languages, identify package managers, discover manifests (`package.json`, `requirements.txt`, `pom.xml`, `go.mod`, `Cargo.toml`, `Gemfile`).
**Tools:** GitPython, GitHub API

### 2. Dependency Analyzer Agent
Parse dependencies, detect transitive dependencies, build the dependency graph, compare versions.

### 3. SBOM Generator Agent
Generate a standardized SBOM (CycloneDX, SPDX) capturing dependency, version, license, and hash for every package.

### 4. Vulnerability Intelligence Agent
Collects CVEs, GHSA, NVD, and OSV data — **and** feeds a broader **Threat Intelligence Graph**:

```
Package → Maintainer → Publisher → GitHub Repo → Contributor
        → Known Malware → Typosquat → Exploit → Company Using It
```

This lets the AI reason over *relationships* — a compromised maintainer account, a typosquatted name, a suspicious publisher — rather than only individual CVE IDs. It's also where KIMI extends past pure CVEs to detect malicious packages, poisoned AI-generated code, compromised GitHub Actions, malicious containers, signed-but-malicious releases, MCP server compromise, and AI-agent supply chain attacks.

### 5. Reachability Analysis Agent
The core differentiator carried over from the original design. Instead of asking "does a vulnerability exist," it asks "is the vulnerable code path actually reachable?" via AST analysis, call graph generation, and control flow analysis — dramatically reducing false positives.

### 6. Risk Assessment Agent
Scores vulnerabilities using CVSS, reachability, exploit maturity, internet exposure, and license risk — now enriched by prior incidents pulled from the Organizational Security Knowledge Graph ("we saw this pattern before, here's what happened").

### 7. Patch Generator Agent — Multi-Candidate
Rather than producing one fix, this agent generates several candidates and scores them on competing dimensions:

| Candidate | Security | Compatibility | Notes |
|---|---|---|---|
| A | 95% | 80% | Minimal-diff patch |
| B | 92% | 99% | Safer upgrade path, smaller behavior change |
| C | 100% | Requires API migration | Full remediation, higher engineering cost |

The AI selects the candidate that best fits the risk profile and organizational tolerance — not just the first patch that compiles.

### 8. Digital Twin Agent *(new)*
Instead of testing a patch directly against the live repo, KIMI spins up a **digital twin**:

```
Repository → Digital Twin → Apply Patch → Simulate Deployment
   → Chaos Testing → Performance Testing → Exploit Testing → Only then: PR
```

This validates not just "does it pass unit tests" but "does the patched system survive real operating conditions and an active exploit attempt."

### 9. Security Simulation Agent *(new)*
Before deployment, generates thousands of simulated attack paths against the twin — essentially a Monte Carlo simulation for cyberattacks:

```
Generate Attack Paths → Can Attacker Reach DB? → Can Attacker Reach Secrets?
   → Can Attacker Exploit API? → Predict Breach Probability → Recommend Safest Patch
```

### 10. QA Validation Agent
Runs unit, integration, and regression tests, linting, and build verification (`pytest`, `npm test`, `mvn test`, `cargo test`).

### 11. Security Auditor Agent
Produces audit logs, compliance reports, license summaries, and plain-language risk explanations.

### 12. Release Manager Agent
```
Tests Pass → Patch Valid → Simulation Acceptable → Human Approval (if high-risk)
   → Create Pull Request → Merge → Deploy
```

### 13. Runtime Observation Agent *(new)*
This is what closes the loop and makes the system feel self-healing rather than static. After deployment it watches production logs, crashes, failed deployments, runtime exceptions, suspicious API usage, and memory spikes:

```
Patch Passed Tests → Production Crashed → Rollback → Remember Why
   → Don't Generate a Similar Patch Again
```

Every outcome — successful exploit, developer response, review comments, rollback, final recommendation — is written back into the Organizational Security Knowledge Graph. This is organizational security memory, not just code memory.

## Organizational Security Knowledge Graph *(evolution of "Immune Memory")*

The original "Immune Memory" concept — learn a pattern in Repo A, apply it in Repo B — is generalized into a persistent graph every agent queries before acting:

```
Package → CVE → Patch → Affected API → Commit → Developer
   → Testing Result → Risk → Rollback History
```

Over time, this becomes the platform's core value proposition: **every security incident, anywhere in the organization, improves every future decision, everywhere in the organization.**

## Autonomous Workflow

```
Repository
   → Scan Source
   → Generate SBOM
   → Dependency Graph
   → Fetch CVEs + Threat Intelligence
   → Reachability Analysis
   → Risk Ranking (informed by Knowledge Graph)
   → Generate Candidate Patches (A/B/C)
   → Build Digital Twin
   → Simulate Deployment / Chaos / Performance / Exploit
   → Monte Carlo Breach Probability per Candidate
   → Select Optimal Patch
   → Run Tests
   → Create Pull Request
   → Dashboard Update
   → [Post-Deploy] Runtime Observation
   → Write Outcome to Knowledge Graph
```

## AI Models

**LLM:** GPT-5.5 / GPT-4.1 / Llama 3 — patch generation, code explanation, migration guidance, attack-path reasoning
**Embedding Model:** semantic similarity, dependency search, knowledge graph retrieval
**Graph Analysis:** Neo4j, NetworkX — dependency relationships, Threat Intelligence Graph, Organizational Security Knowledge Graph

## Technology Stack

**Backend:** Python, FastAPI
**Agent Framework:** LangGraph, CrewAI, AutoGen
**Static Analysis:** Tree-sitter, Semgrep, CodeQL
**Dependency Analysis:** Syft, Trivy, Grype
**Vulnerability & Threat Sources:** NVD, GitHub Advisories, OSV, OpenSSF Scorecard, Socket.dev
**Database:** PostgreSQL, Neo4j, Redis
**Simulation:** container-based digital twin environment (Docker/K8s ephemeral namespaces), chaos-engineering harness
**Dashboard:** React, Next.js, Tailwind
**CI/CD:** GitHub Actions, Docker, Kubernetes
**Monitoring:** Prometheus, Grafana

> Note on Package Health Scoring: OpenSSF Scorecard and Socket.dev already do this well. KIMI does **not** present its own health score as a novel feature — it consumes Scorecard/Socket signals as one input into risk scoring and the Threat Intelligence Graph, and differentiates on what it *does* with that signal (simulation, patch selection, organizational memory) rather than on computing the score itself.

## Dashboard

**Repository Health:** repositories, languages, last scan, open issues
**SBOM Viewer:** interactive dependency tree
**Risk Heatmap:** Critical / High / Medium visual bars
**AI Recommendations:** e.g. "Upgrade axios 1.6.1 → 1.6.5 — fixes CVE, 99% compatibility, twin-tested"
**Pull Request Status:** pending / testing / approved / merged
**Knowledge Graph Explorer** *(new)*: browse past incidents, rollbacks, and how one repo's patch informed another's
**Security Report:** executive summary, critical CVEs, dependency graph, reachability findings, license compliance, SBOM, recommended fixes, simulation results, test results, patch summary

## Bonus Features

- **AI Code Reviewer** — reviews PRs for insecure code, SQL injection, secrets, hardcoded credentials
- **Multi-Repository Intelligence** — monitor 100+ repositories with a shared dependency graph and shared organizational memory
- **Supply Chain Attack Simulator** — simulate malicious npm packages, dependency confusion, typosquatting, compromised maintainers
- **Secure Dependency Recommendation Engine** — recommend alternative packages with lower CVE history, better maintenance, better license, not just "update this version"
- **Autonomous Release Approval** — low-risk updates auto-merge; high-risk updates require human approval
- **AI-Agent & MCP Supply Chain Watch** *(new)* — extend detection to compromised MCP servers, poisoned AI-generated code, and malicious agent tool chains, reflecting 2026-era threats rather than only classic package CVEs

## Evaluation Mapping

| Evaluation Metric | KIMI Capability |
|---|---|
| Vulnerability Detection | CVE + Reachability Analysis + Threat Intelligence Graph (malicious packages, typosquats, compromised maintainers) |
| Patch Quality | Multi-candidate AI-generated patches, scored and selected, validated in a digital twin |
| Test Coverage | Unit, integration, regression, linting, chaos, performance, and exploit simulation |
| Automation Level | End-to-end multi-agent orchestration with closed-loop runtime learning |
| Explainability | AI rationale, risk scores, audit logs, browsable Knowledge Graph |
| System Architecture | Modular agent-based design with two persistent knowledge graphs |
| Production Readiness | GitHub Actions, Docker, Kubernetes, approval gates, digital-twin pre-deployment validation |
| Organizational Learning *(new)* | Every incident, rollback, and developer response permanently improves future decisions org-wide |

## What Makes This Project Stand Out

Many teams will wrap a dashboard around Trivy or Grype and call it "AI." KIMI differentiates on genuine autonomous reasoning and memory:

- Prioritizes vulnerabilities based on actual code reachability and organizational history, not just CVSS scores.
- Generates and evaluates *multiple* candidate patches rather than a single fix, and tests each one inside a digital twin under chaos, performance, and exploit conditions before a human ever sees it.
- Runs Monte Carlo attack-path simulation to estimate breach probability, not just "vulnerability present / absent."
- Extends detection beyond CVEs to malicious packages, poisoned AI-generated code, compromised CI/CD and MCP infrastructure — the threats a 2026 platform actually faces.
- Closes the loop with a Runtime Observation Agent so that a rollback in one repository becomes a permanent lesson for every other repository the organization owns.
- Treats Package Health Score honestly — as an input signal from existing tools (Scorecard, Socket), not a manufactured novelty.

The narrative shift from "an autonomous CVE scanner that patches code" to **"an organizational cyber immune system that continuously learns, simulates, validates, and improves across repositories"** is what ties the strongest ideas — Knowledge Graph, Digital Twin, Security Simulation — into one cohesive platform rather than a collection of separate security tools.
