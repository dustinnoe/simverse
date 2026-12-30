# Twilio SaaS Twin

<span class="sv-pill">Hostnames: `twilio.simverse`, `api.twilio.simverse`, `verify.twilio.simverse`</span>

The Twilio SaaS twin emulates Twilio's Programmable Messaging (SMS and WhatsApp), Programmable Voice, Incoming Phone Numbers, Accounts, and Verify v2 APIs. It enforces Twilio's HTTP Basic Authentication scheme, accepts standard `application/x-www-form-urlencoded` (as well as JSON) request bodies, manages stateful OTP verification flows, and dispatches real form-encoded `StatusCallback` webhooks signed with Twilio's HMAC-SHA1 `X-Twilio-Signature` header.

## Authentication

All API endpoints under `/2010-04-01/*` and `/v2/*` require **HTTP Basic Authentication** using one of Twilio's two documented credential pairs:

1. **Account SID + Auth Token:** `Authorization: Basic base64("<AccountSid>:<AuthToken>")`
2. **API Key SID + API Key Secret:** `Authorization: Basic base64("<ApiKeySid>:<ApiKeySecret>")`

Bearer tokens (`Authorization: Bearer ...`) and other non-Basic schemes are rejected. Missing, malformed, unknown, expired, or revoked credentials return HTTP `401 Unauthorized` with `WWW-Authenticate: Basic realm="Twilio API"` and Twilio's documented error envelope:

```json
{"code":20003,"message":"Authenticate","more_info":"https://www.twilio.com/docs/errors/20003","status":401}
```

### Built-in Default Credentials

| Credential Type | Username (SID) | Password (Secret) |
| :--- | :--- | :--- |
| Account Auth Token | `AC00000000000000000000000000000001` | `simverse_twilio_auth_token` |
| API Key | `SK00000000000000000000000000000001` | `simverse_twilio_api_secret` |

Additional credentials can be seeded under `saas.twilio.accounts`, `saas.twilio.api_keys`, `saas.twilio.credentials`, or `saas.twilio.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/` | Unauthenticated health check (`{"service":"simverse-twilio","status":"ok","api_version":"2010-04-01"}`) |
| `GET`, `POST` | `/2010-04-01/Accounts.json` | List accounts (filterable by `FriendlyName`, `Status`) or create a subaccount (`AC...`) with active credentials |
| `GET`, `POST` | `/2010-04-01/Accounts/{AccountSid}.json` | Retrieve or update (`FriendlyName`, `Status`) an account |
| `GET`, `POST` | `/2010-04-01/Accounts/{AccountSid}/Messages.json` | List messages (filterable by `To`, `From`, `DateSent`) or send an SMS/WhatsApp message (`SM...`, `queued` -> `delivered`, signed `StatusCallback`) |
| `GET`, `POST`, `DELETE` | `/2010-04-01/Accounts/{AccountSid}/Messages/{Sid}.json` | Retrieve, update/redact (`Body`), or delete (`204`) a message |
| `GET`, `POST` | `/2010-04-01/Accounts/{AccountSid}/Calls.json` | List calls (filterable by `To`, `From`, `Status`, `StartTime`) or initiate an outbound call (`CA...`, requires `Url`, `Twiml`, or `ApplicationSid`) |
| `GET`, `POST`, `DELETE` | `/2010-04-01/Accounts/{AccountSid}/Calls/{Sid}.json` | Retrieve, update (`Status=completed\|canceled`, `Url`, `Twiml`), or delete (`204`) a call |
| `GET`, `POST` | `/2010-04-01/Accounts/{AccountSid}/IncomingPhoneNumbers.json` | List provisioned phone numbers (filterable by `PhoneNumber`, `FriendlyName`) or purchase a number (`PN...` via `PhoneNumber` or `AreaCode`) |
| `GET`, `POST`, `DELETE` | `/2010-04-01/Accounts/{AccountSid}/IncomingPhoneNumbers/{Sid}.json` | Retrieve, update webhook URLs or `FriendlyName`, or release (`204`) a phone number |
| `GET`, `POST` | `/v2/Services` | List Verify v2 services or create a new Verify service (`VA...`, requires `FriendlyName`) |
| `GET`, `POST`, `DELETE` | `/v2/Services/{Sid}` | Retrieve, update, or delete (`204`) a Verify v2 service |
| `POST` | `/v2/Services/{Sid}/Verifications` | Start an OTP verification (`VE...`) over `sms`, `email`, `call`, or `whatsapp` (generates a 6-digit OTP or accepts `CustomCode`) |
| `GET`, `POST` | `/v2/Services/{Sid}/Verifications/{VeSid}` | Retrieve a verification record or update its status (`canceled` or `approved`) |
| `POST` | `/v2/Services/{Sid}/VerificationCheck` | Validate `To` (or `VerificationSid`) + `Code` against the active pending OTP; returns `status: "approved"` (`valid: true`) on match or `status: "pending"` (`valid: false`) on mismatch |

!!! info "Outbound StatusCallback Signatures (`X-Twilio-Signature`)"
    When `StatusCallback` is supplied on a message or call, the twin asynchronously sends an `application/x-www-form-urlencoded` HTTP `POST` signed with `X-Twilio-Signature`. Following Twilio's official validation algorithm, the twin concatenates the exact callback URL with each sorted POST parameter name and value (`url + k1 + v1 + k2 + v2 ...`), computes HMAC-SHA1 using the account's `AuthToken`, and base64-encodes the digest.

## Examples

```bash
# Send an SMS with a signed StatusCallback webhook
curl --cacert simverse-ca.pem -X POST \
  https://api.twilio.simverse/2010-04-01/Accounts/AC00000000000000000000000000000001/Messages.json \
  -u AC00000000000000000000000000000001:simverse_twilio_auth_token \
  --data-urlencode "To=+15551234567" \
  --data-urlencode "From=+15550001111" \
  --data-urlencode "Body=Deployment finished on prod-us-east" \
  --data-urlencode "StatusCallback=https://collector.simverse/twilio-status"

# Start an outbound Voice call using API Key credentials
curl --cacert simverse-ca.pem -X POST \
  https://api.twilio.simverse/2010-04-01/Accounts/AC00000000000000000000000000000001/Calls.json \
  -u SK00000000000000000000000000000001:simverse_twilio_api_secret \
  --data-urlencode "To=+15551234567" \
  --data-urlencode "From=+15550001111" \
  --data-urlencode "Twiml=<Response><Say>P1 incident acknowledged.</Say></Response>"

# Create a Verify v2 service, trigger an SMS OTP, and check the code
curl --cacert simverse-ca.pem -X POST https://verify.twilio.simverse/v2/Services \
  -u AC00000000000000000000000000000001:simverse_twilio_auth_token \
  --data-urlencode "FriendlyName=Acme Login MFA"

curl --cacert simverse-ca.pem -X POST \
  https://verify.twilio.simverse/v2/Services/<VA_SID>/Verifications \
  -u AC00000000000000000000000000000001:simverse_twilio_auth_token \
  --data-urlencode "To=+15551234567" \
  --data-urlencode "Channel=sms"

curl --cacert simverse-ca.pem -X POST \
  https://verify.twilio.simverse/v2/Services/<VA_SID>/VerificationCheck \
  -u AC00000000000000000000000000000001:simverse_twilio_auth_token \
  --data-urlencode "To=+15551234567" \
  --data-urlencode "Code=<6_DIGIT_OTP>"
```

## Minimal Twin & Scenario Configuration

To start with an empty Twilio twin using only the built-in default account (`AC00000000000000000000000000000001`) and API key (`SK00000000000000000000000000000001`):

```yaml
saas:
  twilio: {}
```

Supported seed keys under `saas.twilio`: `auth` / `api_keys[]` / `credentials[]` / `tokens[]`, `accounts[]`, `incoming_phone_numbers[]`, `messages[]`, `calls[]`, `verify_services[]`, and `verifications[]`.

```yaml
saas:
  twilio:
    accounts:
      - sid: AC11111111111111111111111111111111
        friendly_name: Acme Incident Paging
        auth_token: acme_twilio_auth_token
    incoming_phone_numbers:
      - sid: PN11111111111111111111111111111111
        account_sid: AC11111111111111111111111111111111
        phone_number: "+15550199999"
        friendly_name: Pager Dispatch
        sms_url: https://collector.simverse/twilio/inbound-sms
    verify_services:
      - sid: VA11111111111111111111111111111111
        account_sid: AC11111111111111111111111111111111
        friendly_name: Acme SSO MFA
        code_length: 6
    verifications:
      - sid: VE11111111111111111111111111111111
        service_sid: VA11111111111111111111111111111111
        account_sid: AC11111111111111111111111111111111
        to: "+15551234567"
        channel: sms
        code: "482910"
```
