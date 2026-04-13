# SymmetricEncryptionEcto

Ecto parameterized types and query helpers for [symmetric_encryption](https://github.com/reidmorrison/symmetric_encryption) (Elixir), with behavior aligned to **ClarityEncryption** on the Ruby side: **rollout-safe reads** (`allow_plaintext`), **query helpers** for fixed-IV fields, optional **plaintext matching in queries** (`include_plaintext`), and **multi-cipher** OR matching for key rotation.

## Requirements

- Elixir ~> 1.10
- Ecto ~> 3.5
- `symmetric_encryption` configured at runtime (ciphers in application config — see that library’s docs)

## Installation

The app is not published on public Hex under this name today; depend on Git (pin a tag or ref for reproducible builds):

```elixir
def deps do
  [
    {:symmetric_encryption_ecto, github: "bpardee/symmetric_encryption_ecto", tag: "v0.3.0"},
    {:symmetric_encryption, github: "reidmorrison/symmetric_encryption"}
  ]
end
```

Pin `tag` (or use `ref:`) to the revision you depend on. You still need `jason` and `ecto` as transitive deps or declare them explicitly if you pin versions.

## Configure `symmetric_encryption`

Encryption and decryption stay in **`symmetric_encryption`**. Configure ciphers (and optional multiple versions for rotation) before using the types or query helpers — for example:

```elixir
# config/config.exs (example shape; match your key management)
config :symmetric_encryption,
  ciphers: [
    %{key: "...", iv: "...", version: 2},
    %{key: "...", iv: "...", version: 1}
  ]
```

See the [symmetric_encryption](https://github.com/reidmorrison/symmetric_encryption) project and [Rocket Job encryption docs](https://encryption.rocketjob.io) for full setup.

## Schema: encrypted string and JSON fields

Use **`SymmetricEncryptionEcto.Type.String`** or **`SymmetricEncryptionEcto.Type.JSON`** (not a generic `SymmetricEncryptionEcto.Type`).

```elixir
defmodule MyApp.User do
  use Ecto.Schema

  schema "users" do
    # Random IV: more entropy per row; not equality-queryable
    field :secret_note, SymmetricEncryptionEcto.Type.String, random_iv: true

    # Fixed IV + optional rollout: deterministic ciphertext; reads tolerate legacy plaintext
    field :email, SymmetricEncryptionEcto.Type.String,
      random_iv: false,
      compress: true,
      allow_plaintext: true

    field :payload, SymmetricEncryptionEcto.Type.JSON, random_iv: false
  end
end
```

### `allow_plaintext` (reads / rollout)

- **`true`** — On load, values that are not treated as encrypted (`SymmetricEncryption.encrypted?/1`) are returned as plaintext (strings as-is; JSON decoded after optional decrypt path). Encrypted values are decrypted as usual.
- **`false` or `nil`** — Always decrypt; cleartext in the column will error.

Writes still **encrypt** on `dump` as usual.

## Query helpers (fixed IV only)

Queryable fields **must** use **`random_iv: false`**. Otherwise **`SymmetricEncryptionEcto.NonQueryableAttributeError`** is raised (same intent as ClarityEncryption’s `NonQueryableAttributeError`). When the schema is known, **`where_encrypted`**, **`find_encrypted`**, and **`queryable_encrypted`** also inspect the field type and raise if that field is declared with **`random_iv: true`**. Low-level **`encrypt_for_query` / `encrypt_for_query_versions`** only validate the **`random_iv:`** option you pass, not the schema field—use the helpers above when possible.

| Function / macro | Purpose |
|------------------|---------|
| `encrypt_for_query/2` | Single ciphertext using the **default** cipher — for hand-written `where` fragments. |
| `encrypt_for_query_versions/2` | List of ciphertexts, **one per configured cipher version** (deduplicated) — key rotation. |
| `where_encrypted/4` | Pipe a **schema module** or **`Ecto.Query`**: `User \|> where_encrypted(:email, value, opts)` — like `User.where_encrypted(...)`. Schema is inferred from the queryable so **`include_plaintext` defaults match Ruby**. |
| `find_encrypted/5` | `SymmetricEncryptionEcto.find_encrypted(Repo, Schema, field, plaintext, opts)` — schema is applied like the model in Ruby; same match as `where_encrypted`, `limit 1`, `repo.one/1`. |
| `queryable_encrypted/4` | `where: ^queryable_encrypted(u, :email, value, opts)` — uses **`schema:` in opts only** (no access to outer `from`). |
| `queryable_encrypted/5` | `where: ^queryable_encrypted(u, User, :email, value, opts)` — **Ruby-style** explicit schema (5th arg is opts; pass `[]` or keywords). |
| `plaintext_column_value/2` | Raw DB bytes for a plaintext row (`type: :json` → `Jason.encode!/1` of maps). |

**`require SymmetricEncryptionEcto`** for `queryable_encrypted`.

### `include_plaintext` (same idea as ClarityEncryption)

- **`allow_plaintext`** on the field → affects **loading** (decrypt vs tolerate plaintext).
- **`include_plaintext`** in query opts → affects **whether the query also matches plaintext rows**.

Behavior:

- **`include_plaintext: true`** — Match ciphertext (all cipher versions) **or** the raw column value.
- **`include_plaintext: false`** — Ciphertext only.
- **Omitted or `nil`** — Default to the field’s **`allow_plaintext`** on the schema, **when the schema is known**:
  - **`where_encrypted/4`**: from **`schema:`** in opts, else the **schema module** if the queryable is `User`, else the schema on the root **`from`** of an **`Ecto.Query`**.
  - **`find_encrypted/5`**: always has the **schema** argument (like the Ruby model).
  - **`queryable_encrypted/4`**: only **`schema:`** in opts (use **`queryable_encrypted/5`** or **`schema:`** for Ruby-style defaults).
  - If the schema **cannot** be resolved, plaintext is **not** OR’d (safe default).

JSON fields: pass **`type: :json`** in query opts.

### Examples

```elixir
import Ecto.Query
require SymmetricEncryptionEcto

# Like User.where_encrypted(email: "...") — schema from User, include_plaintext defaults from field
MyApp.User
|> SymmetricEncryptionEcto.where_encrypted(:email, "user@example.com", random_iv: false)

SymmetricEncryptionEcto.find_encrypted(
  MyApp.Repo,
  MyApp.User,
  :email,
  "user@example.com",
  random_iv: false
)

# Composed query: Ruby-style explicit schema (5-arg macro)
from(u in MyApp.User,
  where:
    ^SymmetricEncryptionEcto.queryable_encrypted(
      u,
      MyApp.User,
      :email,
      "user@example.com",
      random_iv: false
    )
)

# Or pass schema in opts with queryable_encrypted/4
from(u in MyApp.User,
  where:
    ^SymmetricEncryptionEcto.queryable_encrypted(u, :email, "user@example.com",
      random_iv: false,
      schema: MyApp.User
    )
)

# Manual equality (default cipher only)
where(query, [u], u.email == ^SymmetricEncryptionEcto.encrypt_for_query("user@example.com", random_iv: false))
```

## Rollout checklist (ClarityEncryption-style)

1. Add encrypted field types with **`allow_plaintext: true`** while the column still has plaintext rows.
2. While migrating, rely on **default `include_plaintext`** (from the field) when using **`User \|> where_encrypted(...)`** / **`find_encrypted(..., User, ...)`**, or pass **`include_plaintext: true`** explicitly when you need to force plaintext matching.
3. Backfill; then set **`allow_plaintext: false`** and stop matching plaintext in queries.

## License

See the repository’s license file if present.
