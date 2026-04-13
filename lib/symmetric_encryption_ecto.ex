defmodule SymmetricEncryptionEcto do
  @moduledoc """
  Ecto types and query helpers for [`symmetric_encryption`](https://github.com/reidmorrison/symmetric_encryption),
  aligned with ClarityEncryption-style rollout and fixed-IV querying.

  See the project **README** for setup, `allow_plaintext` / `include_plaintext`, the API table, and examples.
  """

  import Ecto.Query, only: [from: 2]
  import Ecto.Query.API, only: [type: 2]

  alias SymmetricEncryptionEcto.Loader

  @doc "Raw DB value for a plaintext row (`type: :json` → encoded JSON). See README."
  def plaintext_column_value(plaintext, opts \\ []) do
    case Keyword.get(opts, :type, :string) do
      :json -> json_encode_for_query(plaintext)
      :string -> plaintext
    end
  end

  @doc false
  def include_plaintext_match?(opts, schema_resolved, field)
      when is_list(opts) and is_atom(field) do
    case Keyword.fetch(opts, :include_plaintext) do
      {:ok, true} -> true
      {:ok, false} -> false
      {:ok, nil} -> allow_plaintext_from_schema(schema_resolved, field)
      :error -> allow_plaintext_from_schema(schema_resolved, field)
    end
  end

  @doc false
  def resolve_schema_for_queries(queryable, opts) when is_list(opts) do
    Keyword.get(opts, :schema) || schema_from_queryable(queryable)
  end

  @doc false
  def assert_queryable_schema_field!(schema_mod, field) when is_atom(field) do
    cond do
      is_nil(schema_mod) ->
        :ok

      not function_exported?(schema_mod, :__schema__, 2) ->
        :ok

      true ->
        case schema_mod.__schema__(:type, field) do
          {:parameterized, mod, p_opts}
          when mod in [SymmetricEncryptionEcto.Type.String, SymmetricEncryptionEcto.Type.JSON] ->
            if field_encrypts_with_random_iv?(p_opts) do
              raise SymmetricEncryptionEcto.NonQueryableAttributeError, field: field
            end

          _ ->
            :ok
        end
    end
  end

  defp field_encrypts_with_random_iv?(p_opts) when is_list(p_opts),
    do: Keyword.get(p_opts, :random_iv, true) != false

  defp field_encrypts_with_random_iv?(p_opts) when is_map(p_opts),
    do: Map.get(p_opts, :random_iv, true) != false

  defp schema_from_queryable(mod) when is_atom(mod) do
    case Code.ensure_loaded(mod) do
      {:module, ^mod} ->
        if function_exported?(mod, :__schema__, 2), do: mod, else: nil

      _ ->
        nil
    end
  end

  defp schema_from_queryable(%Ecto.Query{from: nil}), do: nil

  defp schema_from_queryable(%Ecto.Query{from: from}) do
    case from.source do
      {_, schema} when is_atom(schema) and schema != nil ->
        schema_from_queryable(schema)

      _ ->
        nil
    end
  end

  defp schema_from_queryable(_), do: nil

  @doc """
  Encrypts with the **default** cipher only (`:random_iv` must be `false`).
  Use `encrypt_for_query_versions/2` for all cipher versions. Options: README.
  """
  def encrypt_for_query(plaintext, opts) do
    opts = Keyword.put_new(opts, :random_iv, false)
    assert_fixed_iv!(opts)
    encrypt_query_plaintext(plaintext, opts)
  end

  @doc "One ciphertext per configured cipher version (deduplicated). See README."
  def encrypt_for_query_versions(plaintext, opts) do
    opts = Keyword.put_new(opts, :random_iv, false)
    assert_fixed_iv!(opts)

    SymmetricEncryption.Config.ciphers()
    |> Enum.map(& &1.version)
    |> Enum.uniq()
    |> Enum.map(&encrypt_query_plaintext(plaintext, Keyword.put(opts, :version, &1)))
    |> Enum.uniq()
  end

  defp encrypt_query_plaintext(plaintext, opts) do
    case Keyword.get(opts, :type, :string) do
      :json ->
        plaintext
        |> json_encode_for_query()
        |> SymmetricEncryption.Encryptor.encrypt(opts)

      :string ->
        SymmetricEncryption.Encryptor.encrypt(plaintext, opts)
    end
  end

  defp json_encode_for_query(map) when is_map(map), do: Jason.encode!(map)
  defp json_encode_for_query(bin) when is_binary(bin), do: bin

  @doc "Pipes a schema or `Ecto.Query`; matches all cipher versions and optional plaintext. See README."
  def where_encrypted(queryable, field, plaintext, opts) when is_atom(field) do
    schema_resolved = resolve_schema_for_queries(queryable, opts)
    assert_queryable_schema_field!(schema_resolved, field)

    encs = encrypt_for_query_versions(plaintext, opts)
    [first | rest] = encs
    plain_col = plaintext_column_value(plaintext, opts)
    include_pt = include_plaintext_match?(opts, schema_resolved, field)

    # `type(^..., :string)` avoids re-running the field's ParameterizedType dump on values that
    # are already DB-shaped (ciphertext or raw plaintext column bytes). Plain `== ^enc` would
    # encrypt `enc` again and never match.
    q =
      Enum.reduce(
        rest,
        from(q in queryable, where: field(q, ^field) == type(^first, :string)),
        fn enc, acc ->
          from(q in acc, or_where: field(q, ^field) == type(^enc, :string))
        end
      )

    if include_pt do
      from(q in q, or_where: field(q, ^field) == type(^plain_col, :string))
    else
      q
    end
  end

  @doc "Same matching as `where_encrypted/4`, then `limit(1)` and `repo.one/1`. See README."
  def find_encrypted(repo, schema, field, plaintext, opts) when is_atom(field) do
    opts = Keyword.put_new(opts, :schema, schema)

    schema
    |> where_encrypted(field, plaintext, opts)
    |> Ecto.Query.limit(1)
    |> repo.one()
  end

  @doc "`dynamic` for `where: ^...`. Requires `require SymmetricEncryptionEcto`. Pass `schema:` in opts for defaults; see README."
  defmacro queryable_encrypted(var, field_name, plaintext, opts \\ []) do
    quote do
      SymmetricEncryptionEcto.__queryable_encrypted_body__(
        unquote(var),
        unquote(field_name),
        unquote(plaintext),
        unquote(opts)
      )
    end
  end

  @doc "Like `queryable_encrypted/4` but schema module is explicit (Ruby-style). See README."
  defmacro queryable_encrypted(var, schema_mod, field_name, plaintext, opts) do
    quote do
      opts_with_schema = Keyword.put_new(unquote(opts), :schema, unquote(schema_mod))

      SymmetricEncryptionEcto.__queryable_encrypted_body__(
        unquote(var),
        unquote(field_name),
        unquote(plaintext),
        opts_with_schema
      )
    end
  end

  @doc false
  defmacro __queryable_encrypted_body__(var, field_name, plaintext, opts_val) do
    quote do
      import Ecto.Query, only: [dynamic: 2]
      import Ecto.Query.API, only: [type: 2]

      opts_val = unquote(opts_val)
      plaintext_val = unquote(plaintext)
      field_atom = unquote(field_name)

      encs = SymmetricEncryptionEcto.encrypt_for_query_versions(plaintext_val, opts_val)
      plain_col = SymmetricEncryptionEcto.plaintext_column_value(plaintext_val, opts_val)
      schema_resolved = SymmetricEncryptionEcto.resolve_schema_for_queries(nil, opts_val)
      SymmetricEncryptionEcto.assert_queryable_schema_field!(schema_resolved, field_atom)

      incl =
        SymmetricEncryptionEcto.include_plaintext_match?(
          opts_val,
          schema_resolved,
          field_atom
        )

      dyn_enc =
        encs
        |> Enum.reduce(nil, fn enc, acc ->
          if acc == nil do
            dynamic(
              [unquote(var)],
              field(unquote(var), ^field_atom) == type(^enc, :string)
            )
          else
            dynamic(
              [unquote(var)],
              ^acc or field(unquote(var), ^field_atom) == type(^enc, :string)
            )
          end
        end)

      if incl do
        dynamic(
          [unquote(var)],
          ^dyn_enc or field(unquote(var), ^field_atom) == type(^plain_col, :string)
        )
      else
        dyn_enc
      end
    end
  end

  defp allow_plaintext_from_schema(nil, _), do: false

  defp allow_plaintext_from_schema(schema_mod, field) do
    if function_exported?(schema_mod, :__schema__, 2) do
      case schema_mod.__schema__(:type, field) do
        {:parameterized, SymmetricEncryptionEcto.Type.String, p_opts} ->
          Loader.allow_plaintext_enabled?(p_opts)

        {:parameterized, SymmetricEncryptionEcto.Type.JSON, p_opts} ->
          Loader.allow_plaintext_enabled?(p_opts)

        _ ->
          false
      end
    else
      false
    end
  end

  defp assert_fixed_iv!(opts) do
    if Keyword.get(opts, :random_iv) != false do
      raise SymmetricEncryptionEcto.NonQueryableAttributeError,
        field: Keyword.get(opts, :field, :encrypted_field)
    end
  end
end
