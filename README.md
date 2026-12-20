# CloudEagle — Integration Builder | Working PoC

Independent product-management interview assignment; not an official CloudEagle product.

**[Open live demo](https://cloudeagle-integration-builder-poc.vercel.app/)** — no installation, login, vendor credentials, or paid model access required.

## What this demonstrates

Document-driven generation of read-only REST integrations with a reviewable API plan, eight Python code files, actual mock execution, and human approval before recording a demo release. Each integration has a separate status and can be saved and resumed. The UI is based on the revised engineering workspace design.

```mermaid
flowchart TD
 A[OpenAPI JSON / bundled Calendly excerpt] --> B[Offline endpoint classifier]
 B --> C[Engineer reviews plan and mappings]
 C --> D[Deterministic Python compiler]
 D --> E[Review code and download ZIP]
 E --> F[Execute trusted modules against mock API]
 F --> G{Tests passed?}
 G -->|No| E
 G -->|Yes| H[Human approval]
 H --> I[Record demo release]
```

## Walkthrough

1. Open All Integrations and select Create Integration.
2. Load Calendly JSON (or paste a supported OpenAPI 3.x JSON document).
3. Analyze Documentation; inspect authentication, endpoints and mapping assumptions.
4. Confirm & Generate Code.
5. Review the generated files and optionally download the ZIP.
6. Confirm Code & Continue.
7. Test Permission Failure to see blocked validation.
8. Run Actual Mock Tests and review the results.
9. Approve for Release, then Confirm Controlled Release.
10. Open Release History. Repeat with Test Workspaces JSON to demonstrate a different API contract.
11. Use Save & Exit during either workflow to switch integrations and resume from the saved stage. Hover over help markers for explanations.

## Generated outputs

`client.py` (API client), `auth.py` (auth setup), `users.py` and `usage.py` (retrieval), `errors.py` (error handling), `pagination.py`, `logging_config.py`, and `test_integration.py`. Export also includes the integration plan and executable mock harness. Run the exported test entry point using Python 3.10+ after reviewing the code.

## Prototype stack and cost guardrail

- Vercel Hobby hosting, static HTML/CSS/JavaScript, Python standard-library serverless handler, browser-local storage.
- A small offline Naive Bayes endpoint classifier trained on synthetic descriptions plus deterministic code generation. This is **not** a generative LLM. The deployed build disables all LLM calls. No Bedrock, paid tokens, database subscription, or external vendor calls.
- A separate local-only variant under `local/` has an optional Ollama Qwen2.5-Coder 1.5B endpoint-selection path (2,048-token context, 100 output tokens, four attempts per process, no automatic download or cloud fallback). Local inference was not verified. Default is offline classification.
- Production recommendation (subject to internal validation): managed coding-capable model on the existing CloudEagle cloud ecosystem, with deterministic execution, retrieval of approved integration references, sandbox testing and human approval. The PoC does not implement that production LLM architecture.

## Document contract

The bundled Calendly example is a curated public-API contract excerpt, not a live documentation fetch. Test Workspaces is fictional. Custom documents must be OpenAPI 3.x JSON (60,000 characters max), with a fixed HTTPS base URL, static GET endpoints, bearer token or header API key, and explicit response/pagination mapping extensions: `x-items`, `x-next`, `x-page-param`, `x-user-id` / `x-usage-user` and optional `x-email`. See `examples/`.

Calendly references: [organization memberships](https://developer.calendly.com/api-docs/calendly-api/organizations/list-organization-memberships), [scheduled events](https://developer.calendly.com/api-docs/calendly-api/scheduled-events/list-scheduled-events). Scheduled-event count by host is a usage proxy, not true logins or attendance.

## Validation and known limitations

- Real mock tests cover authentication, users, usage, pagination, error handling, redacted logging, read-only operations and executable-code equivalence. Mock data is synthetic; passing is not evidence of live vendor compatibility.
- Arbitrary URL/PDF/YAML ingestion, full schema resolution, OAuth token exchange, writes, live credentials, existing integration modification, actual production release and rollback are out of scope.
- Code can be edited/exported; execution of changed logic is blocked. The harness executes trusted compiler output against synthetic transport only. Comment-only edits are permitted after revalidation.
- Browser-local state is not durable multi-user storage. No enterprise authentication, tenant isolation, or production security certification is claimed. Use only public/synthetic inputs.
- Hosted validation/approval evidence is HMAC-signed and bound to the plan and file digest, but stateless tickets can be replayed until their 24-hour expiry, including after a later failed test. This known limitation requires server-side revocation and single-use approval evidence before real deployment.
- Local and hosted regression tests use different evidence implementations. The live configuration endpoint and deployment were verified; full live browser end-to-end verification remains pending.

## Run locally / reproduce

Hosted code is at `api/handler.py` and `public/index.html`. The published source files match the deployed build; the signing key is an environment variable, not in source. To redeploy to your own Vercel project, configure a new random secret of at least 32 characters as `POC_EVIDENCE_KEY` via project environment settings. Never commit the value. Do not deploy on a metered plan if zero spend is required.

For local-only usage (Python 3.10+; no dependencies):

```sh
cd local
python3 server.py
```

Open http://127.0.0.1:8765. To run tests:

```sh
# from repository root
python3 -m unittest discover -s tests -v
cd local
python3 -m unittest -v test_poc.py
```

See `tests/` and `local/test_results.txt`. The two runners use synthetic data only. The hosted and local configurations intentionally differ; do not use the local-only optional LLM in the hosted build.

## Source layout

- `api/handler.py` — deployed classifier, compiler, mock engine, signed-evidence serverless API.
- `public/index.html` — deployed interactive workspace.
- `vercel.json`, `requirements.txt` — deployment config and standard-library runtime.
- `examples/` — sample input documents.
- `tests/` — hosted regression suite and results.
- `local/` — optional standalone local variant and tests.
