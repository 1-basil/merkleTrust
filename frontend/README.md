# MerkleTrust web app

React 18, Vite, Tailwind CSS 4, react-router and lucide-react. IBM Plex is bundled, so the
page loads nothing from third parties.

```bash
# from the repository root
python -m uvicorn api.main:app --port 8000
python -m scripts.manage_users create alice --role admin   # first time only

# in frontend/
npm ci
npm run dev          # http://localhost:5173, proxies /api to port 8000
npm run build        # dist/, which FastAPI also serves at /
```

`VITE_API_TARGET` points the dev proxy at another API. `VITE_API_BASE` is for a build hosted
apart from the API: set it to the API's origin at build time, add the web app's origin to
`MERKLETRUST_CORS_ORIGINS`, and name the API in `connect-src` in `vercel.json`.

| Route | Purpose |
|---|---|
| `/scan` | Add a file and follow the check; recent results |
| `/results/:jobId` | The two answers, the Merkle tree of changes with proofs, findings, fingerprints, signed record |
| `/history` | Every check, searchable |
| `/trusted` | Official builds; administrators add, approve, reject and revoke them |
| `/audit` | The audit log, its verification and the signed head |

The page shows the backend's own risk score and level (`core/scoring.py`). Whether an app is
the trusted version is a separate answer and never changes that number.
