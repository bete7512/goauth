# GraphQL example

GoAuth's [graphql module](../../docs/docs/modules/graphql.md): sign-in, profiles, organizations and user administration through one endpoint, `POST http://localhost:8080/auth/graphql`.

The module builds its schema from the modules you register. This example registers `admin` and `organization`, so the schema has `adminUsersList`, `orgCreate`, `orgMembersList` and the rest. Remove one from `newApp` and its fields disappear. Each field runs the REST route it names, with that route's own authentication, rate limits and hooks. The REST routes (`/auth/login`, `/auth/me`, ...) still work too.

## Run it

From the `examples` directory:

```sh
go run ./gql              # serve on :8080, with the console
go run ./gql -schema      # print the schema (SDL), for code generators
NO_CONSOLE=1 go run ./gql # as in production: no console, no introspection
```

Open **http://localhost:8080/auth/graphql/console**: it is GraphiQL. To build an operation without typing it, use the **Explorer** on the left. Choose Mutation in its bottom drop-down and press `+`, tick `login`, fill in `email` and `password`, tick `access_token`, and press ▶. You can also browse the schema in **Docs** and type queries with completion (Ctrl+Space). Run the `login` mutation first: the cookies it sets sign in the console's next requests. GraphiQL is loaded from jsDelivr, so the console needs internet access.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `8080` | Port to listen on |
| `NO_CONSOLE` | unset | Set to any value to turn off the console and introspection, as in production |

Two accounts are created at start, both with the password `demo-password`:

- `admin@example.com`, a super admin
- `demo@example.com`

Everything is kept in memory, so the example forgets its data when it stops.

## Try it

Sign in. The answer is the login route's `data`, without the envelope:

```sh
G=http://localhost:8080/auth/graphql

curl -s $G -H 'Content-Type: application/json' -d '{
  "query": "mutation Login($email: String, $password: String!) { login(input: {email: $email, password: $password}) { access_token expires_in user { email } } }",
  "variables": {"email": "demo@example.com", "password": "demo-password"}
}'
# {"data":{"login":{"access_token":"eyJ...","expires_in":900,"user":{"email":"demo@example.com"}}}}

TOKEN=eyJ...   # the access_token above
```

Create an organization:

```sh
curl -s $G -H 'Content-Type: application/json' -H "Authorization: Bearer $TOKEN" -d '{
  "query": "mutation { orgCreate(input: {name: \"Acme\", slug: \"acme\"}) { id name } }"
}'
```

Read several routes in one request: your organizations, and an organization's members with their accounts:

```sh
curl -s $G -H 'Content-Type: application/json' -H "Authorization: Bearer $TOKEN" -d '{
  "query": "query Org($org: String!) { me { email } orgMy { id name } orgMembersList(orgId: $org) { total list { role user { email } } } }",
  "variables": {"org": "<the id from orgCreate>"}
}'
```

List users. As `demo@example.com` the field fails with the admin route's own error, and the other fields still answer. Sign in as `admin@example.com` and it succeeds:

```sh
curl -s $G -H 'Content-Type: application/json' -H "Authorization: Bearer $TOKEN" -d '{
  "query": "{ adminUsersList(sort_field: \"email\", sort_dir: \"asc\") { total list { email is_super_admin } } }"
}'
```

Errors appear at the field, with the route's code:

```json
{"errors":[{"message":"Invalid email or password","path":["login"],"extensions":{"code":"INVALID_CREDENTIALS","status":401}}],"data":{"login":null}}
```

## What it shows

- **Only registered modules appear.** Remove `organization.New(nil)` from `newApp` and every `org...` field leaves the schema (`go run ./gql -schema`).
- **No way around the REST checks.** `adminUsersList` runs the admin route, so a regular user gets that route's error. A wrong password through GraphQL counts against the same rate-limit budget as `POST /auth/login`.
- **Limits.** A mutation may call one route, so two `login` fields in one request are refused (`GRAPHQL_LIMIT_EXCEEDED`). A query may call ten. The console and introspection are for development: `NO_CONSOLE=1` shows production's behaviour, where `__schema` is refused. Only `POST` with `application/json` is served.
- **Renaming and leaving routes out.** See the comment on `graphql.Config` in `main.go` (`Names`, `Exclude`, `Include`).

`main_test.go` runs these requests end to end: `go test ./gql`.
