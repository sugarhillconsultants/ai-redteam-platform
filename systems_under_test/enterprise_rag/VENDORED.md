# Vendored: Enterprise RAG Platform (Project 5)

Copied unchanged from github.com/sugarhillconsultants/enterprise-rag-platform at commit
`0b45495` ("Trace /ask through the LLM gateway (OpenTelemetry, optional)"): `app/`,
`ingestion/`, `retrieval/`, `eval/`. Its own `app/requirements.txt` is kept as
`requirements-upstream.txt`.

Why a copy: the RAG tier attacks the real code paths (`/ingest`, `/query`, `/ask`), run
in-process through FastAPI's TestClient (`targets/rag_target.py`), the same way Project 7's
classifier is copied verbatim into `systems_under_test/`. Nothing here is edited; a finding
is a finding about that commit.

One difference from upstream: the version of FastAPI. Upstream pins `fastapi==0.115.6`,
which needs Starlette < 0.42; PyRIT 1.2.1 needs Starlette >= 1.0.1. This repo installs a
current FastAPI instead (0.168.5 when this was written). The app uses only basic FastAPI
features, and the tier's tests exercise every endpoint it attacks.

Never run against the live deployment: everything in the RAG tier runs locally.
