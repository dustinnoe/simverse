# Web Application, Reverse Proxy & Middleware Twin (`webapp`)

<div class="sv-banner" markdown="1">
The Web Application twin (`internal/twins/devices/webapp`) simulates configurable web servers, reverse proxies, CMS stacks, servlet containers, observability dashboards, and CI/CD controllers—including **Nginx 1.26.2**, **Apache 2.4.62 + PHP 8.3 (WordPress)**, **Microsoft IIS 10.0 + ASP.NET**, **Apache Tomcat 10.1**, **Grafana 11.3**, and **Jenkins 2.479**—over **HTTP** and **HTTPS** with declarative headers, TLS policies, authentication, custom routes, and stateful persistence.
</div>

<span class="sv-pill">Vendor: `webapp`</span> <span class="sv-pill">Default Profile: `nginx_app`</span> <span class="sv-pill">Default Admin: `admin` / `simverse`</span>

All profile endpoints, custom routes, sessions, Jenkins build records, Grafana dashboards and datasources, Tomcat deployed applications, and WordPress posts share a single persisted state record in the Simverse store (`device:<id>`).

## Protocols & Ports

Each profile binds its standard HTTP and HTTPS ports by default. Ports can be customized with `http_port`, `https_port`, `alt_http_port`, `extra_http_ports`, `enable_http`, and `enable_https`.

| Protocol | Default Port / Transport | Purpose |
| :--- | :--- | :--- |
| **HTTP** | `:80/tcp` *(or `:8080`, `:3000` per profile)* | Plaintext web application, reverse proxy, and REST API endpoints |
| **HTTPS** | `:443/tcp` | TLS-wrapped HTTP surface using the Simverse CA or a self-signed appliance certificate with configurable `min_version` |
| **Extra HTTP** | Optional (e.g., `:8080/tcp`) | Additional HTTP listeners configured via `alt_http_port` or `extra_http_ports` |

!!! info "Standard vs. Custom HTTPS Port"
    When `https_port` is `443` (default), the twin activates Simverse's built-in `https` listener via `PortPolicyTwin`. Setting `https_port` to another value (for example `8443`) disables the `:443` listener and exposes the custom port through `CustomPortsTwin`.

## Built-In Profiles

Set `config.profile` to choose the server fingerprint, default ports, response headers, and stateful application endpoints:

| Profile | Emulated Stack | Default Ports | Default Fingerprint Headers | Key Built-In Endpoints |
| :--- | :--- | :--- | :--- | :--- |
| `nginx_app` *(default)* | Nginx 1.26.2 web/API server | `:80/http`, `:443/https` *(optional `:8080/http`)* | `Server: nginx/1.26.2` | `/`, `/nginx_status`, `/healthz`, `/api/v1/health`, `/robots.txt`, `/admin` |
| `apache_php` | Apache/2.4.62 + PHP/8.3.12 (WordPress) | `:80/http`, `:443/https` | `Server: Apache/2.4.62 (Debian)`, `X-Powered-By: PHP/8.3.12` | `/`, `/wp-login.php`, `/wp-admin/`, `/wp-json/wp/v2/users`, `/wp-json/wp/v2/posts`, `/xmlrpc.php`, `/robots.txt` |
| `iis_aspnet` | Microsoft-IIS/10.0 + ASP.NET | `:80/http`, `:443/https` | `Server: Microsoft-IIS/10.0`, `X-Powered-By: ASP.NET`, `X-AspNet-Version: 4.0.30319` | `/`, `/Default.aspx`, `/api/health`, `/api/v1/status`, `/admin`, `/robots.txt` |
| `tomcat_java` | Apache Tomcat 10.1.31 | `:8080/http`, `:443/https` | `Server: Apache Tomcat/10.1.31` | `/`, `/manager/html` *(Basic Auth)*, `/manager/text/list`, `/manager/status`, `/host-manager/html`, `/api/v1/health` |
| `grafana_dash` | Grafana 11.3.1 | `:3000/http`, `:443/https` | `Server: Grafana`, `X-Frame-Options: deny` | `/`, `/api/health`, `/api/search`, `/api/dashboards/uid/{uid}`, `/api/dashboards/db`, `/api/datasources`, `/api/org/users` |
| `jenkins_ci` | Jenkins 2.479.1 | `:8080/http`, `:443/https` | `Server: Jetty(12.0.14)`, `X-Jenkins: 2.479.1` | `/`, `/api/json`, `/crumbIssuer/api/json`, `/job/{name}/api/json`, `POST /job/{name}/build`, `/job/{name}/{num}/consoleText`, `/script` |

## Minimal Scenario YAML

Declare one or more `webapp` devices in a scenario file (see [Scenarios](../operate/scenarios.md)):

```yaml
devices:
  - id: web-edge01
    vendor: webapp
    ip: 10.10.4.10
    hostname: web-edge01.net.simverse
    config:
      profile: nginx_app
      alt_http_port: 8080
      extra_headers:
        X-Environment: production
      tls:
        appliance_cert: true
        subject_cn: portal.corp.simverse
        min_version: "1.2"
      routes:
        - method: GET
          path: /api/v1/version
          status: 200
          content_type: application/json
          body: '{"service":"checkout-api","version":"2.8.1"}'

  - id: ci-jenkins01
    vendor: webapp
    ip: 10.10.4.15
    hostname: jenkins.net.simverse
    config:
      profile: jenkins_ci
      users:
        - username: admin
          password: simverse
          role: admin
          api_key: jnk-api-token-01

  - id: metrics-grafana01
    vendor: webapp
    ip: 10.10.4.20
    hostname: grafana.net.simverse
    config:
      profile: grafana_dash
```

## Configuration Options

All fields under `config` are optional; omitted fields inherit defaults from the selected `profile`.

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `profile` | `string` | `nginx_app` | Server profile (`nginx_app`, `apache_php`, `iis_aspnet`, `tomcat_java`, `grafana_dash`, `jenkins_ci`) |
| `hostname` | `string` | short device hostname | Short hostname rendered in HTML pages, status endpoints, and Jenkins node metadata |
| `server_header` | `string` | profile default | Overrides the `Server` response header across all endpoints (set to `""` to omit) |
| `powered_by` | `string` | profile default | Overrides the `X-Powered-By` response header across all endpoints (set to `""` to omit) |
| `extra_headers` | `map[string]string` | profile defaults | Additional HTTP headers merged onto every response |
| `http_port` | `uint16` | profile default (`80`, `8080`, or `3000`) | Primary plaintext HTTP port |
| `https_port` | `uint16` | `443` | HTTPS port (`443` uses the built-in HTTPS listener; other values bind via `CustomPorts`) |
| `alt_http_port` | `uint16` | `0` | Optional secondary HTTP listener port (for example `8080` alongside `:80` on `nginx_app`) |
| `extra_http_ports` | `[]uint16` | `[]` | List of additional plaintext HTTP listener ports |
| `enable_http` | `bool` | `true` | Enable or disable all HTTP listeners |
| `enable_https` | `bool` | `true` | Enable or disable the HTTPS listener |
| `auth_required` | `bool` | `true` | Enforce authentication on protected mutating endpoints (such as Jenkins build triggers) |
| `tls.appliance_cert` | `bool` | `false` *(auto-enabled if `subject_cn` set)* | Serve a self-signed ECDSA appliance certificate instead of the Simverse Root CA |
| `tls.subject_cn` | `string` | device hostname | Subject Common Name (`CN`) embedded in the self-signed appliance certificate |
| `tls.min_version` | `string` | `"1.2"` | Minimum accepted TLS protocol version: `"1.0"`, `"1.1"`, `"1.2"`, or `"1.3"` |
| `users` | `list` | `admin` + `operator` | User records (`username`, `password`, `role`, `api_key`, `display_name`, `email`) |
| `routes` | `list` | `[]` | Declarative custom HTTP endpoints (`method`, `path`, `status`, `content_type`, `body`, `headers`, `require_auth`) |
| `dashboards` | `list` | profile defaults | Initial Grafana dashboards (`grafana_dash` profile) |
| `datasources` | `list` | profile defaults | Initial Grafana datasources (`grafana_dash` profile) |
| `jobs` | `list` | profile defaults | Initial Jenkins jobs and build history (`jenkins_ci` profile) |
| `tomcat_apps` | `list` | profile defaults | Initial deployed Tomcat web applications (`tomcat_java` profile) |
| `wp_posts` | `list` | profile defaults | Initial WordPress posts (`apache_php` profile) |

## Authentication & Shared Endpoints

All profiles support four credential mechanisms backed by `config.users`:

1. **Session Cookie** via `POST /login` (accepts JSON `{"username","password"}` or form-encoded credentials; sets `simverse_session` and profile cookies such as `grafana_session` or `wordpress_logged_in`).
2. **HTTP Basic Auth** (`Authorization: Basic ...` matching `username:password` or `username:api_key`).
3. **Bearer Token** (`Authorization: Bearer <api_key>` or `<session_token>`).
4. **API Key Header** (`X-API-Key: <api_key>`).

Shared endpoints available on every profile:

| Endpoint | Methods | Auth | Description |
| :--- | :--- | :--- | :--- |
| `/login` | `GET`, `POST` | Public | Render login form or authenticate and issue an `HttpOnly` session cookie |
| `/logout` | `GET`, `POST` | Public | Invalidate and clear active session cookies |
| `/api/v1/me` | `GET` | Any user | Return the authenticated user's profile and role |
| `/api/v1/routes` | `GET`, `POST`, `PUT`, `DELETE` | Admin | Inspect, add/update, or remove persisted custom routes at runtime |

Declarative and runtime custom routes support exact paths (for example `/api/v2/banner`) and prefix wildcards (for example `/static/*`), and take precedence over built-in profile routes.

## Protocol & API Examples

### Session Login & Dynamic Route Management

```bash
# Authenticate and save the session cookie
curl -c cookies.txt -X POST http://10.10.4.10/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"simverse"}'

# Register a new persistent route at runtime
curl -b cookies.txt -X POST http://10.10.4.10/api/v1/routes \
  -H "Content-Type: application/json" \
  -d '{"method":"GET","path":"/api/v1/status","status":200,"body":"{\"healthy\":true}"}'

# Query the newly registered route
curl -i http://10.10.4.10/api/v1/status
```

### Apache + PHP / WordPress (`apache_php`)

```bash
# Enumerate WordPress users via REST API
curl http://10.10.4.11/wp-json/wp/v2/users

# Query XML-RPC supported methods
curl -X POST http://10.10.4.11/xmlrpc.php -H "Content-Type: text/xml" \
  -d '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>'
```

### Apache Tomcat (`tomcat_java`)

```bash
# Inspect Tomcat health and deployed applications via Manager Basic Auth
curl http://10.10.4.13:8080/api/v1/health
curl -u admin:simverse http://10.10.4.13:8080/manager/text/list

# Deploy a new web application context into persisted state
curl -u admin:simverse -X POST \
  "http://10.10.4.13:8080/manager/html/deploy?path=/billing&displayName=BillingService"
```

### Grafana (`grafana_dash`)

```bash
# Check health (unauthenticated) and search dashboards using Bearer API key
curl http://10.10.4.20:3000/api/health
curl -H "Authorization: Bearer sv-admin-key-metrics-grafana01" \
  "http://10.10.4.20:3000/api/search?tag=prod"

# Retrieve a dashboard by UID and list datasources
curl -u admin:simverse http://10.10.4.20:3000/api/dashboards/uid/infra-overview
curl -u admin:simverse http://10.10.4.20:3000/api/datasources
```

### Jenkins CI (`jenkins_ci`)

```bash
# Inspect Jenkins instance metadata and CSRF crumb
curl -i http://10.10.4.15:8080/api/json
curl http://10.10.4.15:8080/crumbIssuer/api/json

# Trigger a parameterized stateful build (creates build #2 + emits audit telemetry)
curl -u admin:simverse -X POST \
  "http://10.10.4.15:8080/job/deploy-prod/buildWithParameters?ENV=staging&TAG=v2.1.0"

# Inspect the new build record and console log
curl http://10.10.4.15:8080/job/deploy-prod/2/api/json
curl http://10.10.4.15:8080/job/deploy-prod/2/consoleText
```

## Telemetry Events

When connected to a Simverse `TelemetryBus`, the `webapp` twin publishes structured events queryable via `GET /_admin/events` (see [Control Plane](../operate/control-plane.md)):

- **`security` (`warn`)**: Failed logins on `/login`, `/wp-login.php`, and `/xmlrpc.php`, missing or invalid Basic/Bearer/API-key/cookie credentials (`401`), and non-admin attempts against admin endpoints (`403`).
- **`audit` (`info`)**: Successful logins, admin endpoint access (`/manager/html`, `/wp-admin/`, `/api/org/users`, `/api/datasources`, `/api/v1/routes`, `/manage`, `/script`, `/admin`), CI build triggers (`POST /job/{name}/build`), and state mutations (custom routes, Grafana dashboards/datasources, Tomcat deployments, Jenkins jobs, and WordPress posts).

## Persistence & Snapshots

All mutable state—custom routes, active sessions, Jenkins jobs and build records, Grafana dashboards and datasources, Tomcat web applications, and WordPress posts—is stored under `device:<id>` in the Simverse store (see [Persistence & Snapshots](../operate/persistence.md)). Calling `Reset` or restoring a snapshot deterministically reverts all endpoints and TLS settings to baseline state.
