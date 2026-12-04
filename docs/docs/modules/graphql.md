---
id: graphql
title: GraphQL Module
seoTitle: "GraphQL API for Go authentication"
description: "GraphQL API for Go authentication with GoAuth: one endpoint for sign-up, login, profiles and admin, with the same checks, rate limits and hooks as REST."
keywords: ["golang graphql auth", "go graphql authentication", "graphql login api go", "graphql user management go", "gqlgen auth alternative"]
sidebar_label: GraphQL
sidebar_position: 20
---

# GraphQL Module

The graphql module serves your GoAuth routes through one GraphQL endpoint. Register it and every eligible route of the modules you registered becomes a root field: `GET` routes on `Query`, every other method on `Mutation`. A module you did not register adds nothing to the schema.

Each field runs the route it names, in the same process, through that route's own middleware: authentication, CSRF, rate limits, captcha, admission and hooks. GraphQL is another way to call the same routes, never a way around them.

It is **experimental**. It depends on no other module and adds one Go dependency, [`github.com/vektah/gqlparser/v2`](https://github.com/vektah/gqlparser) (parsing and validation only).

## Registration

```go
import "github.com/bete7512/goauth/pkg/modules/graphql"

gql := graphql.New(nil)
if err := a.Use(gql); err != nil {
    return err
}
// ... a.Use(other modules), in any order ...
if err := a.Initialize(ctx); err != nil {
    return err
}

// The schema, for code generators (gqlgen, graphql-codegen, Apollo):
os.WriteFile("schema.graphql", []byte(gql.SDL()), 0o644)
```

A runnable example with organizations and administration, and a scenario test, is in [`examples/gql`](https://github.com/bete7512/goauth/tree/main/examples/gql).

The schema is built when `Initialize` finishes, from the OpenAPI documents of the registered modules. `Initialize` fails if two routes would become the same field; rename one with `Names`.

## Configuration

| Field | Default | Meaning |
|---|---|---|
| `Path` | `/graphql` | Where the endpoint is mounted, under `BasePath`. |
| `Include` | all | Offer only routes whose names match these patterns (`"core.*"`, `"org.members.list"`). |
| `Exclude` | none | Remove routes matching these patterns. Wins over `Include`. |
| `Names` | derived | Route name → field name, to resolve a collision or choose your own. |
| `Introspection` | `false` | Answer `__schema` and `__type`, and suggest names in error messages. Turn it on in development only; use `SDL()` for tooling. |
| `Console` | `false` | Serve [GraphiQL](#console) at `Path + "/console"`. Needs `Introspection`, since it shows the schema. |
| `ConsoleCDN` | `https://cdn.jsdelivr.net/npm` | Where the console loads GraphiQL and React from. A mirror must serve the same files: each is pinned by its integrity hash. |
| `MaxQueryBytes` | `16384` | Longest query text. |
| `MaxTokens` | `2000` | Most lexical tokens in a query, enforced while parsing. |
| `MaxDepth` | `15` | Deepest nesting of selections, fragments expanded. |
| `MaxFields` | `500` | Most fields an operation selects once fragments are expanded. |
| `MaxQueryFields` | `10` | Most routes one query calls. |
| `MaxMutationFields` | `1` | Most routes one mutation calls. Raising it lets one request carry several sign-in attempts or changes. |
| `MaxResponseBytes` | `2097152` | Most of one route's answer that is read; a larger answer is an error for that field. |

## Endpoints

| Method | Path | Route name | What it does |
|---|---|---|---|
| POST | `/graphql` | `graphql.execute` | Runs one GraphQL operation. |
| GET | `/graphql/console` | `graphql.console` | GraphiQL (`Console` only). |
| GET | `/graphql/console/assets/{file}` | `graphql.console.asset` | The script that connects GraphiQL to the endpoint, and its stylesheet (`Console` only). |

The request is one JSON object, `{"query", "operationName", "variables", "extensions"}`, sent as `application/json`. Batches (a JSON array), `GET` requests and other content types are refused: a query in a URL ends up in logs, and form posts are what cross-site request forgery sends. Responses are `application/json`, or `application/graphql-response+json` when the client accepts it; both carry `Cache-Control: no-store`.

## Flow

**Field names.** A route name becomes a camelCase field name, with the `core.` prefix dropped: `core.login` → `login`, `core.me` → `me`, `org.members.list` → `orgMembersList`, `admin.users.get` → `adminUsersGet`.

**Arguments.** Path parameters and query parameters become arguments of the same name; a JSON request body becomes `input`. Required parameters and required body properties are non-null.

```graphql
mutation { login(input: {email: "ada@example.com", password: "..."}) { access_token user { email } } }
query { adminUsersList(limit: 20, sort_field: "created_at") { total list { id email } } }
mutation { adminUsersDelete(id: "4f6c...") }
```

**Results.** A route's envelope is unwrapped: the field's value is the envelope's `data`. Output field names are the JSON names (`access_token`, `created_at`); a JSON name that is not a GraphQL name is changed to one. A route whose success answer carries no data (`204`, or a message only) is a `Boolean` that is `true` when it succeeds. Free-form objects are the `JSON` scalar. Enums are `String`s whose description lists the allowed values. All output fields are nullable, so one failing field does not null its parent.

**Errors.** A route's error becomes a GraphQL error at that field, with the route's own code and message, as REST answers them:

```json
{"errors":[{"message":"invalid credentials","path":["login"],
  "extensions":{"code":"INVALID_CREDENTIALS","status":401}}],
 "data":{"login":null}}
```

`extensions` carries `status` (the HTTP status the route answered), `details` when the route gave some, and `retry_after` in seconds when the route was rate limited. Every other field still runs.

**Credentials.** The request's headers (authorization, cookies, CSRF token, captcha token, `X-Forwarded-For`) and client address are given to each route, without hop-by-hop and body headers or method overrides. Cookies the routes set (sign-in, refresh, sign-out) are set on the GraphQL response.

**CSRF.** With the csrf module the endpoint itself is checked like any `POST` route, and so is each mutation field. Clients send the token header exactly as they do for REST.

**Rate limits.** Each field counts against its own route's rules, together with the REST route: a sign-in through GraphQL spends the same `credential_ip` budget as `POST /login`. The default rule `graphql_ip` (300 requests per minute per address) also limits the endpoint itself.

## Console

```go
gql := graphql.New(&graphql.Config{Introspection: true, Console: true})
```

`{BasePath}/graphql/console` serves [GraphiQL](https://github.com/graphql/graphiql), the GraphQL IDE most GraphQL tools are built on: an editor with completion (Ctrl+Space) and validation as you type, a documentation explorer for every type and field, Variables and Headers tabs, prettify, and tabs for several operations.

The **Explorer** panel opens on the left, so you can build an operation without writing it. Pick Query or Mutation in the drop-down at its bottom and press `+`. Then tick a field (for example `login`): its required arguments open with a box for each value. Tick the result fields you want and press ▶.

Requests go to the endpoint like any client's. They run as the browser, with its cookies, and with a bearer token if you add an `Authorization` header in the Headers tab. When the csrf module is registered, the console fetches a token from its route and sends it, fetching a new one when it expires. Run the `login` mutation and the session cookies it sets sign in the next requests.

What the page loads:

- **GraphiQL 4.1.2, its Explorer plugin 4.0.6 and React 18.3.1 from a CDN** (`ConsoleCDN`, jsDelivr by default), each pinned by version and by its Subresource Integrity hash. The browser refuses a file whose bytes differ, so a compromised or mistaken CDN cannot change what runs. The console therefore needs access to the CDN; on a network without it, mirror those files and set `ConsoleCDN` to the mirror.
- **One small script of the module's own**, which mounts GraphiQL with a fetcher for the endpoint.

The Content-Security-Policy allows scripts and styles only from the page's own origin and the CDN, requests only to its own origin, and forbids framing and form submission. GraphiQL keeps its tabs, queries and variables in memory, not in the browser's storage, because variables can hold passwords; closing the tab forgets them.

The console shows the whole schema, which is why it needs `Introspection`: turn both on in development, or only where everyone who can reach the console may see the schema.

## Security

Before any route runs, a request is checked in order: its size, its token count while parsing, its depth and expanded field count (fragments are measured once each, so a "fragment bomb" costs linear time), validation against the schema, then how many routes it calls. A refused request runs no route. Fields run one after another, never in parallel.

Introspection and "did you mean" suggestions are off by default. A route served through GraphQL cannot serve another route, and the module's own route, the console (`ui.*`) and the OpenAPI routes are never offered. Protocol endpoints that other servers call in a standard's format (`core.jwks`, the IdP's discovery, key set, authorize, token and UserInfo endpoints, SAML) are not offered either, nor are routes that redirect the browser or answer anything but JSON.

Path arguments that are empty, `.` or `..`, contain `/`, `\` or control characters, or are longer than 512 bytes are refused before the route is called.

A route that panics produces an `INTERNAL_ERROR` at its field; variables are never logged.

## Events and Errors

The module emits no events: the routes the fields call emit theirs, and hooks run as they do for REST.

| Code | Status | Meaning |
|---|---|---|
| `GRAPHQL_BAD_REQUEST` | 400 | Not one JSON object with a `query`, an unknown member, or an operation that cannot be chosen. |
| `GRAPHQL_PARSE_FAILED` | 200 / 400 | The query does not parse, or has more than `MaxTokens` tokens. |
| `GRAPHQL_VALIDATION_FAILED` | 200 / 400 | The query does not validate against the schema, or asks for introspection while it is off. |
| `GRAPHQL_LIMIT_EXCEEDED` | 200 / 400 / 413 | A limit was exceeded: size, depth, field count, routes per operation, request body, or a route's answer size. |
| `GRAPHQL_INVALID_ARGUMENT` | 200 | A path argument was refused, or an argument could not be turned into a request. |
| `GRAPHQL_RESULT_INVALID` | 200 | A route answered something its OpenAPI document does not declare. |
| `GRAPHQL_ROUTE_FAILED` | 200 | The route could not be run. |

Status 200 / 400: with `Accept: application/graphql-response+json`, a request that could not run is answered 400; with `application/json` it is answered 200, as the GraphQL over HTTP specification asks. A `415` answers a request that is not `application/json`. Errors from routes keep the route's own code (`UNAUTHORIZED`, `RATE_LIMIT_EXCEEDED`, `ORG_NOT_FOUND`, ...).

## Limitations

- The schema follows the modules' OpenAPI documents. A route whose document is wrong gives a wrong field; GoAuth's integration suite compares every documented exchange with the routes' real answers to keep them in step.
- Type names come from the documents' component names, so they can differ between modules: the session strategy's login input is `SessionLoginRequestInput`, the stateless one `LoginInput`. Write queries with inline input objects, or regenerate client types from `SDL()` when you change strategy.
- No subscriptions, file uploads, persisted queries or `GET` requests.
- Only `Set-Cookie` is carried from a route's answer to the GraphQL response; other response headers of the routes are not.
- Browser flows (OAuth and SAML sign-in, email verification links, the console, the IdP's pages) stay on their REST routes.
- Mutations call one route by default. Raising `MaxMutationFields` lets one request carry several state changes; they run in order and are not a transaction.
