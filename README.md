# KIMI

KIMI is an evidence-driven organizational cyber immune system for software
supply-chain defense. It inventories repositories, builds SBOMs, correlates
vulnerability and malware intelligence, evaluates reachability, reviews source
code, proposes competing remediations, validates them through execution-provider
adapters, simulates attack paths, and retains organization-scoped security memory.

This repository contains a runnable reference platform and the extension points
needed for production scanner, Git provider, digital-twin, and observability
integrations.

## Local development

Prerequisites: Python 3.12+ and Node.js 20+.

```powershell
python -m pip install -r requirements-dev.txt
python -m uvicorn kimi.main:app --reload
```

The former `sentinelai.main:app` entry point remains available for compatibility.

In a second terminal:

```powershell
cd web
npm install
npm run dev
```

The API is available at `http://127.0.0.1:8000`, API documentation at
`http://127.0.0.1:8000/docs`, and the dashboard at `http://127.0.0.1:5173`.

Run backend tests with:

```powershell
python -m pytest
```

Run frontend verification with:

```powershell
cd web
npm run lint
npm run build
```

## Safety model

Repository content is untrusted. Local mode performs static analysis only by
default. Candidate execution requires an explicitly configured isolated
execution provider. Git writes, merges, deployments, and rollbacks require
policy approval and provider credentials.

See `docs/architecture.md`, `docs/security-model.md`, and the original
`kimi-cyber-immune-system-v2.md` product specification.
