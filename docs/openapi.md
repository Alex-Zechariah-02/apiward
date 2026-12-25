# OpenAPI import and export

Back to the [README](../README.md).

## Import an OpenAPI description

- `apiward policy import-openapi` turns an OpenAPI 3.0 or 3.1 description (JSON, or YAML 1.2) into a new policy file for review.
- It runs offline: it reads only the files it is given, never fetches a `$ref`, and never activates anything.
- Stage the result as a draft, trial it and confirm it like any other change.

```
apiward policy import-openapi --spec <file.json|.yaml|.yml> --api <id> --upstream <id>
  --base <policy.json> [--max-body-bytes <n>] [--with-permits] [--config <settings>] --out <new file> --report <new file>
```

| Flag | Meaning |
|---|---|
| `--spec` | The description, at most 1 MiB; the extension chooses JSON or YAML |
| `--api` | The API to create, or to replace with its operations and the permits that name them |
| `--upstream` | An upstream already in `--base` that serves the API |
| `--base` | The policy to build on, for example the output of `demo policy export` |
| `--max-body-bytes` | Body limit for imported request bodies without `x-apiward-max-bytes`: 1 to 1,048,576, default 16,384 |
| `--with-permits` | Read `x-apiward-roles` into permits, adding missing roles; without it no permit is created, and each operation's roles are reported under `changed` |
| `--config` | The gateway's settings file: the result is checked against its `limits` instead of the defaults |
| `--out`, `--report` | New files; the command never overwrites a file and writes both or neither |

Exit status: `0` every operation mapped; `2` both files written, but some operations were refused or widened (read the report); `1` nothing written (bad flags, unreadable or refused description, an output file exists, or the result does not compile). The result is checked against the default capacity limits, or a deployment's with `--config`; the report's `limits` and a capacity error name the limits used.

**How it maps.**

- Each path and method becomes one operation `<api>.<operationId>`, allowed, with sign-in required unless the description says `security: []`.
- No permits are created unless `--with-permits` reads `x-apiward-roles`; grant roles afterwards.
- A path whose last segment is a parameter (`/orders/{id}`) becomes the prefix `/orders/*`, which also matches deeper paths.
- Header parameters become the header schema; query, path and cookie parameters are listed as not enforced.
- A JSON request body becomes a body rule.
- A request body with JSON and other media types imports the JSON schema; each other type is reported under `changed`, since the gateway refuses it with `415`.
- A header parameter needs a string schema: the gateway validates header values as text.
- Every operation is compiled with the API settings the root `x-apiward-…` members state, so a forward prefix that does not fit is refused per operation.
- Schema `$ref`s inside the file are inlined, descriptive keywords (`description`, `example`, `x-…`) are removed, and an object without `additionalProperties` allows extra fields, as OpenAPI does.
- Every operation is checked by the gateway's own compiler, and the whole result is compiled before anything is written.

**What is refused.**

- An operation is left out, with a code in the report, when it cannot be expressed exactly: `TRACE` (`METHOD_REFUSED`); a missing or invalid `operationId` (`OPERATION_ID_INVALID`, with a suggestion when one fits beside the API name) or one used twice (`OPERATION_ID_DUPLICATE`); a parameter in the middle of a path or a `*` in a path (`PATH_TEMPLATE_UNSUPPORTED`; a gateway target ending in `/*` is a prefix); two operations on the same method and target (`TARGET_COLLISION`); API keys, Basic, mutual TLS, optional sign-in or a requirement naming several schemes, all of which the description would need (`SECURITY_SCHEME_UNSUPPORTED`); a body with no JSON media type (`MEDIA_TYPE_UNSUPPORTED`); a JSON body without a schema (`SCHEMA_MISSING`); `x-apiward-roles` on a public operation (`EXTENSION_INVALID`); a schema keyword the gateway cannot enforce, such as `format`, `pattern` or `oneOf`, a parameter whose `name` or `in` is not a string or whose `required` is not `true` or `false`, a parameter declared twice in one list (an operation may still override a path-level one), a header parameter whose schema is not `type: string`, or two header parameters naming one header in different case (`SCHEMA_KEYWORD_UNSUPPORTED`; dropping it would accept more than described); a `$ref` to another file (`EXTERNAL_REF`), a missing one (`REF_INVALID`) or a circular one (`SCHEMA_CYCLE`); a schema deeper than 16 levels or larger than 4,096 values once inlined (`SCHEMA_LIMIT_EXCEEDED`); and anything else the compiler rejects (`COMPILER_REFUSED`, with its code and field).
- A path item with an operation, `parameters` or an unknown member beside its `$ref` is refused as `SCHEMA_KEYWORD_UNSUPPORTED`: following the reference would drop it. `summary`, `description` and `x-…` are allowed there, and `servers` is listed under `ignored`.
- A path item with no lowercase method but other unknown members (an uppercase `GET`, say) is refused as `METHOD_REFUSED`.
- A `paths` member that is not an object refuses the whole file (an absent one imports no operation).
- YAML anchors, aliases, merge keys, tags, several documents in one file, duplicate or non-string keys and `.nan`/`.inf` refuse the whole file, naming the line.

**Report.** JSON; every list is always present:

```json
{"spec_version": "3.1.0", "description_version": "1.0", "source_format": "yaml", "api": "orders", "operations_in_spec": 8,
 "mapped": [{"method": "GET", "path": "/orders", "operation": "orders.listOrders", "target": "/orders", "auth": "required"}],
 "widened": [{"method": "GET", "path": "/orders/{id}", "operation": "orders.getOrder", "target": "/orders/*", "auth": "required", "note": "matches /orders/<anything>, including deeper paths"}],
 "assumed": [{"operation": "orders.createOrder", "field": "body.max_bytes", "value": 16384}],
 "changed": [{"operation": "orders.updateOrder", "field": "body", "note": "The description allows no body; the gateway refuses a request without one (415 without a JSON Content-Type, else 415 content_encoding unless Content-Encoding is absent or identity, else 400 malformed_json)."}],
 "refused": [{"method": "GET", "path": "/orders/{id}/items", "code": "PATH_TEMPLATE_UNSUPPORTED", "message": "A templated segment followed by more segments cannot be expressed."}],
 "needs_permissions": ["orders.listOrders", "orders.getOrder"],
 "scopes_not_mapped": ["orders:read"],
 "not_enforced": [{"operation": "orders.listOrders", "parameter": "page", "in": "query"}],
 "annotations_removed": [{"operation": "orders.createOrder", "field": "#/components/schemas/NewOrder/description"}],
 "removed_operations": ["orders.old"],
 "removed_permits": [{"role": "customer", "operation": "orders.old"}],
 "added_permits": [], "replaced_settings": ["allow_addresses"], "applied_settings": ["forward"],
 "ignored": ["responses", "servers", "tags"],
 "limits": {"policy_bytes": 65536, "apis": 64, "operations": 256, "roles": 64, "permits": 4096}}
```

`mapped` and `widened` list the imported operations (`note` explains a default they rely on); `assumed` lists values the import chose; `changed` lists behaviour the gateway enforces differently from the description; `refused` entries may add `field` (a JSON Pointer into the description, or the compiler's field) and `suggestion`; `description_version` is the description's `info.version`; `needs_permissions` lists the signed-in operations no role can call yet (also those with an empty `x-apiward-roles`); `added_permits` lists the permits `--with-permits` read from `x-apiward-roles`; `replaced_settings` names the replaced API's settings (`forward`, `cors`, `response_headers`, `allow_addresses`, and `upstream` when `--upstream` differs) the description removed or changed; `applied_settings` names the settings the description's root members give the API; `limits` are the capacity limits the result was checked against; `removed_operations` and `removed_permits` are what replacing `--api` took out of the base; `ignored` names description members with no effect on the policy (`servers`, `responses`, `callbacks`, `webhooks`, `links`, `tags`), and any member of a path item or operation OpenAPI does not define, such as a misspelt `requestbody`.

**Gateway extensions.** An operation may carry the members the export writes; each is checked, and any other `x-apiward-…` member refuses the operation (`EXTENSION_INVALID`):

| Member | Value | Effect |
|---|---|---|
| `x-apiward-target` | the prefix target the path stands for, such as `/orders/*` for `/orders/{rest}` | the operation is mapped, not widened: the description states that deeper paths match |
| `x-apiward-access` | `allow` or `deny` | the operation's access; absent means `allow` |
| `x-apiward-rate` | `{"algorithm": "sliding-window", "count", "window_seconds", "key"}` | the operation's rate rule, as in a policy |
| `x-apiward-max-bytes` | 1 to 1,048,576 | the body limit; needs a request body |
| `x-apiward-roles` | list of role identifiers | the roles permitted, read only with `--with-permits` |
| `x-apiward-when` | `{"hosts", "headers"}`, as in a policy | the operation's host and header conditions |

At the root, `x-apiward-forward`, `x-apiward-cors`, `x-apiward-response-headers` and `x-apiward-addresses` become the imported API's `forward`, `cors`, `response_headers` and `allow_addresses`, each with exactly the members of the policy's; any other member, or a value of another shape, refuses the description.

## Export a policy as OpenAPI

`apiward policy export-openapi` writes one API of a policy as an OpenAPI 3.1 description (JSON, or YAML by the `--out` extension), for review or for tools that read OpenAPI. Importing that file onto the same policy with `--with-permits` gives the same policy back.

```
apiward policy export-openapi --policy <policy.json> --api <id>
  --out <new file.json|.yaml|.yml> --report <new file> [--with-upstream] [--config <settings>]
```

- Each operation becomes the path and method of its target, with `operationId` = the operation identifier without the `<api>.` prefix.
- A prefix target `/orders/*` becomes `/orders/{rest}` with `x-apiward-target: /orders/*`.
- Sign-in required becomes the bearer scheme `apiward`; public becomes `security: []`.
- `info.version` is `sha256:` and the SHA-256 of the policy as the gateway encodes it, so a description names the policy it came from.
- Every operation lists the gateway's own answers under `responses`: its refusals (`400`, `403`, `429`, `503`; `401` when sign-in is required; `413` and `415` with a body), its own failure (`500`) and its answers when the service gives none (`502`, `503`, `504`), each with the body `{"error", "request_id"}`, and `default` for the service's answer.
- A body rule becomes a required `application/json` request body with its schema, `x-apiward-max-bytes` and the limit in its `description`; a header schema becomes header parameters (its root `additionalProperties` is not written, since the gateway checks declared headers only; any other root keyword a parameter cannot carry, such as `enum`, is reported `changed`).
- Access, rate rule and permitted roles go into `x-apiward-access`, `x-apiward-rate` and `x-apiward-roles`; the API's forward rule, browser access, response headers and address allow list go into the root members `x-apiward-forward`, `x-apiward-cors`, `x-apiward-response-headers` and `x-apiward-addresses`, and an operation's conditions into `x-apiward-when`.
- A description holds one operation per path and method, so a second operation on the same target and method (a conditioned one, after the one without conditions) is not exported and is reported `changed`.
- The upstream address is written as a server only with `--with-upstream`.

Exit status: `0` the description means exactly what the policy does; `2` both files written, but something differs (read `changed`): a prefix target, which OpenAPI reads as one segment while the gateway also matches deeper paths; an identifier without the `<api>.` prefix, which comes back with it; a target the import would not read back, which is not exported: one containing `{` or `}`, or `/*`; `1` nothing written. The report lists `exported` (`operation`, `method`, `path`), `changed` (`operation`, `field`, `note`), `omitted` (what a flag would add) and `limits` (the default capacity limits, or the deployment's with `--config`).

## Moving to or from another gateway

- An API's routes, methods and request schemas move between gateways through standard OpenAPI.
- Many gateways can export an API as an OpenAPI description, and `apiward policy import-openapi` turns it into a candidate policy (above).
- In the other direction, `apiward policy export-openapi` writes a description that other gateways' OpenAPI importers can read; they ignore the `x-apiward-*` members.

Sign-in, trusted issuers, roles, rate limits and other gateway-specific settings have no standard form, so they are not translated between products: set them again in the target gateway, and review every imported policy before staging it. Consumers and their credentials stay in the identity provider.
