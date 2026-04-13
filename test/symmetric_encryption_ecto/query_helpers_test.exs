defmodule SymmetricEncryptionEcto.QueryHelpersTest do
  @moduledoc false

  use ExUnit.Case, async: true

  import Ecto.Query
  require SymmetricEncryptionEcto

  alias SymmetricEncryptionEctoTest.FakeRepo

  # Ecto.Query inspect escapes embedded double quotes in bind parameters as \".
  defp json_substring_for_inspect(map) do
    map |> Jason.encode!() |> String.replace("\"", "\\\"")
  end

  defmodule Sample do
    use Ecto.Schema

    schema "samples" do
      field(:email, SymmetricEncryptionEcto.Type.String, random_iv: false)

      field(:legacy_email, SymmetricEncryptionEcto.Type.String,
        random_iv: false,
        allow_plaintext: true
      )

      field(:meta, SymmetricEncryptionEcto.Type.JSON, random_iv: false)

      field(:legacy_meta, SymmetricEncryptionEcto.Type.JSON,
        random_iv: false,
        allow_plaintext: true
      )

      field(:secret, SymmetricEncryptionEcto.Type.String, random_iv: true)
    end
  end

  describe "encrypt_for_query/2" do
    test "matches Type.String.dump for fixed IV string" do
      plain = "find-me@example.com"
      opts = [random_iv: false]
      {:ok, dumped} = SymmetricEncryptionEcto.Type.String.dump(plain, nil, opts)
      assert SymmetricEncryptionEcto.encrypt_for_query(plain, opts) == dumped
    end

    test "matches dump when compress: false is set (opts must match field for DB parity)" do
      plain = "compress-parity@example.com"
      opts = [random_iv: false, compress: false]

      {:ok, dumped} =
        SymmetricEncryptionEcto.Type.String.dump(plain, nil, random_iv: false, compress: false)

      assert SymmetricEncryptionEcto.encrypt_for_query(plain, opts) == dumped
    end

    test "type: :json matches Type.JSON.dump" do
      map = %{"k" => "v"}
      opts = [random_iv: false, type: :json]
      {:ok, dumped} = SymmetricEncryptionEcto.Type.JSON.dump(map, nil, random_iv: false)
      assert SymmetricEncryptionEcto.encrypt_for_query(map, opts) == dumped
    end

    test "raises NonQueryableAttributeError when random_iv is not false" do
      assert_raise SymmetricEncryptionEcto.NonQueryableAttributeError, fn ->
        SymmetricEncryptionEcto.encrypt_for_query("x", random_iv: true)
      end
    end

    test "optional :field appears on NonQueryableAttributeError" do
      assert_raise SymmetricEncryptionEcto.NonQueryableAttributeError, ~r/ssn/, fn ->
        SymmetricEncryptionEcto.encrypt_for_query("x", random_iv: true, field: :ssn)
      end
    end
  end

  describe "encrypt_for_query_versions/2" do
    test "returns one ciphertext per configured cipher version" do
      plain = "multi@example.com"
      opts = [random_iv: false]
      versions = SymmetricEncryptionEcto.encrypt_for_query_versions(plain, opts)

      cipher_versions =
        SymmetricEncryption.Config.ciphers() |> Enum.map(& &1.version) |> Enum.uniq()

      assert length(versions) == length(cipher_versions)
      assert Enum.all?(versions, &is_binary/1)
      assert Enum.uniq(versions) == versions
    end

    test "with type: :json encodes map then encrypts per version" do
      map = %{"x" => 1}
      opts = [random_iv: false, type: :json]
      encs = SymmetricEncryptionEcto.encrypt_for_query_versions(map, opts)
      json = Jason.encode!(map)

      expected =
        SymmetricEncryption.Config.ciphers()
        |> Enum.map(& &1.version)
        |> Enum.uniq()
        |> Enum.map(&SymmetricEncryption.Encryptor.encrypt(json, Keyword.put(opts, :version, &1)))
        |> Enum.uniq()

      assert MapSet.new(encs) == MapSet.new(expected)
    end
  end

  describe "where_encrypted/4" do
    test "ORs every encrypt_for_query_versions ciphertext in inspect" do
      plain = "q@example.com"
      encs = SymmetricEncryptionEcto.encrypt_for_query_versions(plain, random_iv: false)
      q = SymmetricEncryptionEcto.where_encrypted(Sample, :email, plain, random_iv: false)
      inspected = inspect(q)
      for enc <- encs, do: assert(inspected =~ enc)
    end

    test "include_plaintext: true adds raw plaintext equality for strings" do
      plain = "plain@example.com"

      q =
        SymmetricEncryptionEcto.where_encrypted(Sample, :email, plain,
          random_iv: false,
          include_plaintext: true
        )

      assert inspect(q) =~ plain
    end

    test "include_plaintext: false omits plaintext even when field has allow_plaintext" do
      plain = "forced-cipher-only@example.com"

      q =
        SymmetricEncryptionEcto.where_encrypted(Sample, :legacy_email, plain,
          random_iv: false,
          include_plaintext: false
        )

      refute inspect(q) =~ plain
    end

    test "infers include_plaintext from schema when queryable is schema module" do
      plain = "infer@example.com"
      q = SymmetricEncryptionEcto.where_encrypted(Sample, :legacy_email, plain, random_iv: false)
      assert inspect(q) =~ plain
    end

    test "infers schema from Ecto.Query root from" do
      plain = "infer2@example.com"
      base = from(s in Sample)
      q = SymmetricEncryptionEcto.where_encrypted(base, :legacy_email, plain, random_iv: false)
      assert inspect(q) =~ plain
    end

    test "include_plaintext: true with type: :json adds Jason-encoded map to inspect" do
      map = %{"rollout" => true}

      q =
        SymmetricEncryptionEcto.where_encrypted(Sample, :meta, map,
          random_iv: false,
          include_plaintext: true,
          type: :json
        )

      assert inspect(q) =~ json_substring_for_inspect(map)
    end

    test "JSON field infers plaintext OR from legacy_meta allow_plaintext" do
      map = %{"legacy" => 1}

      q =
        SymmetricEncryptionEcto.where_encrypted(Sample, :legacy_meta, map,
          random_iv: false,
          type: :json
        )

      assert inspect(q) =~ json_substring_for_inspect(map)
    end

    test "raises NonQueryableAttributeError for random_iv: true field" do
      assert_raise SymmetricEncryptionEcto.NonQueryableAttributeError, fn ->
        SymmetricEncryptionEcto.where_encrypted(Sample, :secret, "x", random_iv: false)
      end
    end
  end

  describe "find_encrypted/5" do
    test "delegates to repo.one/1 with limit" do
      plain = "repo@example.com"

      SymmetricEncryptionEcto.find_encrypted(FakeRepo, Sample, :email, plain, random_iv: false)

      assert_received {:one, query}
      assert inspect(query) =~ "limit:"
    end
  end

  describe "queryable_encrypted" do
    test "/4 without schema does not OR plaintext for strict field" do
      plain = "strict@example.com"

      q =
        from(s in Sample,
          where: ^SymmetricEncryptionEcto.queryable_encrypted(s, :email, plain, random_iv: false)
        )

      refute inspect(q) =~ plain
    end

    test "/4 with schema: in opts ORs plaintext for legacy_email" do
      plain = "schema-opt@example.com"

      q =
        from(s in Sample,
          where:
            ^SymmetricEncryptionEcto.queryable_encrypted(s, :legacy_email, plain,
              random_iv: false,
              schema: Sample
            )
        )

      assert inspect(q) =~ plain
    end

    test "/5 passes schema for include_plaintext default on legacy_email" do
      plain = "macro5@example.com"

      q =
        from(s in Sample,
          where:
            ^SymmetricEncryptionEcto.queryable_encrypted(
              s,
              Sample,
              :legacy_email,
              plain,
              random_iv: false
            )
        )

      assert inspect(q) =~ plain
    end

    test "dynamic composes with from for strict email" do
      plain = "z@example.com"
      encs = SymmetricEncryptionEcto.encrypt_for_query_versions(plain, random_iv: false)

      q =
        from(s in Sample,
          where: ^SymmetricEncryptionEcto.queryable_encrypted(s, :email, plain, random_iv: false)
        )

      inspected = inspect(q)
      for enc <- encs, do: assert(inspected =~ enc)
    end

    test "/5 raises for random_iv: true field" do
      assert_raise SymmetricEncryptionEcto.NonQueryableAttributeError, fn ->
        from(s in Sample,
          where:
            ^SymmetricEncryptionEcto.queryable_encrypted(
              s,
              Sample,
              :secret,
              "x",
              random_iv: false
            )
        )
      end
    end
  end

  describe "plaintext_column_value/2" do
    test "default string type returns binary as-is" do
      assert SymmetricEncryptionEcto.plaintext_column_value("raw", []) == "raw"
    end

    test "type: :json encodes maps" do
      map = %{"a" => 1}

      assert SymmetricEncryptionEcto.plaintext_column_value(map, type: :json) ==
               Jason.encode!(map)
    end

    test "type: :json leaves binaries unchanged" do
      bin = ~s({"already":"json"})
      assert SymmetricEncryptionEcto.plaintext_column_value(bin, type: :json) == bin
    end
  end

  describe "include_plaintext_match?/3" do
    test "explicit true" do
      assert SymmetricEncryptionEcto.include_plaintext_match?(
               [include_plaintext: true],
               Sample,
               :email
             )
    end

    test "explicit false" do
      refute SymmetricEncryptionEcto.include_plaintext_match?(
               [include_plaintext: false],
               Sample,
               :legacy_email
             )
    end

    test "omitted follows allow_plaintext on field when schema given" do
      assert SymmetricEncryptionEcto.include_plaintext_match?([], Sample, :legacy_email)
      refute SymmetricEncryptionEcto.include_plaintext_match?([], Sample, :email)
    end

    test "nil in opts delegates to schema like omitted" do
      assert SymmetricEncryptionEcto.include_plaintext_match?(
               [include_plaintext: nil],
               Sample,
               :legacy_email
             )
    end
  end

  describe "resolve_schema_for_queries/2" do
    test "returns schema from opts when set" do
      assert SymmetricEncryptionEcto.resolve_schema_for_queries(nil, schema: Sample) == Sample
    end

    test "returns module when queryable is schema" do
      assert SymmetricEncryptionEcto.resolve_schema_for_queries(Sample, []) == Sample
    end

    test "returns nil when queryable is not a schema and opts omit schema" do
      assert SymmetricEncryptionEcto.resolve_schema_for_queries("plain_table", []) == nil
    end

    test "extracts schema from Ecto.Query from" do
      q = from(s in Sample)
      assert SymmetricEncryptionEcto.resolve_schema_for_queries(q, []) == Sample
    end
  end
end
