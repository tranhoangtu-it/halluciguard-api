# halluciguard-api

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](src/halluciguard_api/main.py)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](requirements.txt)
[![TypeScript SDK](https://img.shields.io/badge/SDK-TypeScript-3178C6?logo=typescript&logoColor=white)](sdk/halluciguard.ts)

**HalluciGuard API** — AI Hallucination Firewall as a Service. Detects and filters fabricated APIs, non-existent imports, invalid built-in calls, wrong kwargs, and factual hallucinations in LLM outputs in real time.

<p align="center">
  <img src="assets/quickstart-demo.svg" alt="HalluciGuard API Quickstart Demo" width="840" />
</p>

**One-line Quickstart:** `git clone https://github.com/tranhoangtu-it/halluciguard-api.git && cd halluciguard-api && pip install -r requirements.txt && uvicorn halluciguard_api.main:app --host 0.0.0.0 --port 8000`

## Architecture

```
LLM Output (Code / Text)
   │
   ▼
FastAPI Gateway (src/halluciguard_api/main.py)
   ├── POST /api/v1/validate/code  ──► AST parser + fake builtin / method / import checks
   ├── POST /api/v1/validate/text  ──► Pattern & factual claim validator
   ├── GET  /api/v1/usage          ──► Plan quota & request counter
   └── GET  /health                ──► Public health check
```

## Quick Start

```bash
git clone https://github.com/tranhoangtu-it/halluciguard-api.git
cd halluciguard-api
pip install -r requirements.txt
uvicorn halluciguard_api.main:app --host 0.0.0.0 --port 8000
```

Open interactive Swagger docs at `http://localhost:8000/docs`.

### Docker

```bash
docker build -t halluciguard-api .
docker run -p 8000:8000 halluciguard-api
```

## API Endpoints

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | Public | Service liveness check |
| `POST` | `/api/v1/validate/code` | API Key | AST + stdlib/method hallucination validation |
| `POST` | `/api/v1/validate/text` | API Key | Factual / citation claim validation |
| `GET` | `/api/v1/usage` | API Key | Usage stats & remaining quota |

### Example Request

```bash
curl -X POST http://localhost:8000/api/v1/validate/code \
  -H "Content-Type: application/json" \
  -H "X-API-Key: hg_demo" \
  -d '{"code": "from os import quantum_sort", "language": "python"}'
```

## TypeScript SDK

The typed client in [sdk/halluciguard.ts](sdk/halluciguard.ts) wraps `/api/v1/validate/code`, `/api/v1/validate/text`, and `/api/v1/usage`:

```typescript
import { HalluciGuard } from './sdk/halluciguard';

const guard = new HalluciGuard({ apiKey: 'hg_...', baseUrl: 'http://localhost:8000' });
const result = await guard.validateCode('from os import quantum_sort', 'python');
console.log(result.safe, result.issues);
```

## Project Structure

```text
halluciguard-api/
├── src/halluciguard_api/
│   ├── main.py         # FastAPI endpoints & CORS setup
│   ├── validator.py    # AST, fake builtin, method, and text validation
│   ├── auth.py         # API key auth & usage tracking
│   ├── config.py       # Settings & plan limits
│   └── models.py       # Pydantic request/response schemas
├── sdk/halluciguard.ts # TypeScript SDK
├── Dockerfile
└── railway.toml
```

## Related

- [ai-hallucination-firewall](https://github.com/tranhoangtu-it/ai-hallucination-firewall) — Local pre-commit hallucination firewall CLI & proxy.

## License

MIT — see [LICENSE](LICENSE).
