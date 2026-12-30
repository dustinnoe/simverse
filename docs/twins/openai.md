# OpenAI SaaS Twin

<span class="sv-pill">Hostnames: `openai.simverse`, `api.openai.simverse`</span>

The OpenAI SaaS twin emulates the OpenAI REST API v1 (`https://api.openai.simverse/v1/...`)—covering Bearer API key authentication, model catalog inspection, Chat Completions with deterministic scripted rules, tool calling, JSON mode, and real Server-Sent Events (SSE) streaming, the persisted Responses API, deterministic SHA-256 normalized Embeddings, Files upload and retrieval, Batches lifecycle management, and signed outbound webhooks.

## Authentication

All `/v1/*` endpoints require a valid OpenAI API key presented in the `Authorization` header using the `Bearer` scheme:

```text
Authorization: Bearer <api_key>
```

Optional scoping headers documented by OpenAI are also accepted and echoed on responses:

- `OpenAI-Organization: org-...`
- `OpenAI-Project: proj-...`

Requests with a missing `Authorization` header, a non-`Bearer` scheme, or an unknown, expired, or revoked key receive HTTP `401 Unauthorized` with OpenAI's documented error envelope:

```json
{"error":{"message":"Incorrect API key provided.","type":"invalid_request_error","param":null,"code":"invalid_api_key"}}
```

### Built-in Default Credentials

| Credential Type | Key Value | Usage |
| :--- | :--- | :--- |
| API Key | `sk-simverse-openai-api-key` | `Authorization: Bearer sk-simverse-openai-api-key` |

Additional API keys can be seeded under `saas.openai.api_keys`, `saas.openai.tokens`, `saas.openai.credentials`, or `saas.openai.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/` | Unauthenticated health check (`{"service":"simverse-openai","status":"ok"}`) |
| `GET` | `/v1/models` | List available models (built-in catalog: `gpt-4o`, `gpt-4o-mini`, `o3-mini`, `text-embedding-3-small`, `text-embedding-3-large`, plus any seeded custom models) |
| `GET`, `DELETE` | `/v1/models/{model}` | Retrieve a model object or delete a seeded custom/fine-tuned model |
| `POST` | `/v1/chat/completions` | Generate deterministic completions using `saas.openai.rules` or a prompt-aware fallback; supports `stream: true` (`text/event-stream` SSE ending with `data: [DONE]`), `stream_options.include_usage`, `tools` / `tool_choice`, and `response_format` (`json_object` / `json_schema`) |
| `POST` | `/v1/responses` | Create a persisted OpenAI Responses API object (`resp_...`); supports `model`, `input` (string or item array), `instructions`, `tools`, `tool_choice`, `previous_response_id`, `store`, and `stream: true` SSE events |
| `GET`, `DELETE` | `/v1/responses/{id}` | Retrieve or delete a persisted response by ID |
| `POST` | `/v1/embeddings` | Generate deterministic L2-normalized float vectors derived from SHA-256 of the input text; supports custom `dimensions`, string or array `input`, and `encoding_format` (`float` or `base64`) |
| `GET`, `POST` | `/v1/files` | List files (filterable by `?purpose=...`, paginated with `limit` / `after` / `order`) or upload a file via `multipart/form-data` (`purpose`, `file`) or JSON (`purpose`, `filename`, `content`) |
| `GET`, `DELETE` | `/v1/files/{id}` | Retrieve file metadata or delete a file and its stored content |
| `GET` | `/v1/files/{id}/content` | Download the raw stored bytes of an uploaded file |
| `GET`, `POST` | `/v1/batches` | List batches (paginated with `limit` / `after`) or create an `in_progress` batch job (`batch_...`) referencing an uploaded JSONL `input_file_id` |
| `GET` | `/v1/batches/{id}` | Retrieve a batch job and its `request_counts` |
| `POST` | `/v1/batches/{id}/cancel` | Transition an active batch (`validating`, `in_progress`, `finalizing`) to `cancelling` |

!!! info "Deterministic Scripted Rules & Webhooks"
    Seeded rules under `saas.openai.rules` are evaluated in priority order (`priority` descending, then declaration order) for both `/v1/chat/completions` and `/v1/responses`. A rule can filter by `model`, case-insensitive substring (`contains`), and/or Go regular expression (`regex`), and return either custom assistant text (`response`) or structured `tool_calls`. When `saas.openai.webhooks` is configured, events such as `response.completed` and `batch.cancelled` are delivered asynchronously with Standard Webhooks headers (`webhook-id`, `webhook-timestamp`, and HMAC-SHA256 `webhook-signature: v1,<base64>`).

## Examples

```bash
# List available models with optional organization and project headers
curl --cacert simverse-ca.pem https://api.openai.simverse/v1/models \
  -H "Authorization: Bearer sk-simverse-openai-api-key" \
  -H "OpenAI-Organization: org-acme-secops" \
  -H "OpenAI-Project: proj-triage"

# Stream a chat completion via Server-Sent Events (SSE)
curl --cacert simverse-ca.pem -N -X POST https://api.openai.simverse/v1/chat/completions \
  -H "Authorization: Bearer sk-simverse-openai-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gpt-4o",
    "stream": true,
    "messages": [
      {"role": "user", "content": "Summarize firewall alert 904"}
    ]
  }'

# Create and retrieve a persisted Responses API record
curl --cacert simverse-ca.pem -X POST https://api.openai.simverse/v1/responses \
  -H "Authorization: Bearer sk-simverse-openai-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gpt-4o-mini",
    "instructions": "Respond with a concise triage summary.",
    "input": "Suspicious outbound DNS tunnel from 10.200.0.42"
  }'

# Generate a deterministic 256-dimension normalized embedding
curl --cacert simverse-ca.pem -X POST https://api.openai.simverse/v1/embeddings \
  -H "Authorization: Bearer sk-simverse-openai-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "text-embedding-3-small",
    "input": "zero-trust network segmentation",
    "dimensions": 256
  }'

# Upload a JSONL batch input file and submit a batch job
curl --cacert simverse-ca.pem -X POST https://api.openai.simverse/v1/files \
  -H "Authorization: Bearer sk-simverse-openai-api-key" \
  -F purpose="batch" \
  -F file=@batch_requests.jsonl

curl --cacert simverse-ca.pem -X POST https://api.openai.simverse/v1/batches \
  -H "Authorization: Bearer sk-simverse-openai-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "input_file_id": "file-<id>",
    "endpoint": "/v1/chat/completions",
    "completion_window": "24h"
  }'
```

## Minimal Twin & Scenario Configuration

To start with an empty OpenAI twin using only the built-in API key (`sk-simverse-openai-api-key`) and default model catalog:

```yaml
saas:
  openai: {}
```

Supported seed keys under `saas.openai`: `auth` / `api_keys[]` / `tokens[]` / `credentials[]`, `models[]`, `rules[]`, `files[]`, `batches[]`, `responses[]`, and `webhooks[]`.

```yaml
saas:
  openai:
    api_keys:
      - sk-proj-acme-triage-agent
    models:
      - id: ft:gpt-4o-mini:acme:alert-classifier:001
        owned_by: acme
    rules:
      - model: gpt-4o
        contains: "rotate keys"
        response: "Initiated emergency credential rotation for staging."
      - regex: "isolate host ([0-9.]+)"
        tool_calls:
          - id: call_isolate_01
            type: function
            function:
              name: isolate_endpoint
              arguments:
                ip: "10.200.0.42"
                reason: "c2_beacon"
    files:
      - id: file-nightly-eval
        filename: eval.jsonl
        purpose: batch
        content: |
          {"custom_id":"eval-1","method":"POST","url":"/v1/chat/completions","body":{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Check policy"}]}}
    webhooks:
      - id: wh_openai_audit
        url: https://collector.simverse/openai-events
        events:
          - response.completed
          - batch.cancelled
        secret: whsec_acme_openai_secret
```
