defmodule SymmetricEncryptionEcto.Type.String do
  @moduledoc """
  Perform encryption for an Ecto schema field.

  Example:
    schema do
      ...
      field :password, SymmetricEncryptionEcto.Type.String, random_iv: true
      field :legacy, SymmetricEncryptionEcto.Type.String,
        random_iv: false,
        allow_plaintext: true
      ...
    end

  ## `allow_plaintext`

  Set `allow_plaintext: true` while migrating a column so existing cleartext rows still load.
  `false` and `nil` behave like strict decryption (default).

  Depends on [`:ecto`](https://hexdocs.pm/ecto).
  """

  use Ecto.ParameterizedType

  def type(_opts), do: :string

  def init(opts), do: opts

  def cast(value, _opts) when is_binary(value) do
    {:ok, value}
  end

  def cast(nil, _), do: {:ok, nil}
  def cast(_, _), do: :error

  def load(nil, _loader, _opts), do: {:ok, nil}

  def load(encrypted_value, _loader, opts) do
    SymmetricEncryptionEcto.Loader.load_string(encrypted_value, opts)
  end

  def dump(nil, _dumper, _opts), do: {:ok, nil}

  def dump(value, _dumper, opts) do
    {:ok, SymmetricEncryption.Encryptor.encrypt(value, opts)}
  end

  def equal?(a, b, _opts) do
    a == b
  end
end
