defmodule SymmetricEncryptionEcto.NonQueryableAttributeError do
  @moduledoc """
  Raised when using query helpers on a field that uses a random IV (`random_iv: true`).

  Matches the intent of `ClarityEncryption::NonQueryableAttributeError` in the Ruby engine.
  """
  defexception [:field, :message]

  @impl true
  def exception(opts) do
    field = Keyword.get(opts, :field, :encrypted_field)

    msg =
      Keyword.get(
        opts,
        :message,
        "Cannot query #{inspect(field)} because it is configured with random IV (random_iv: true)"
      )

    %__MODULE__{field: field, message: msg}
  end

  @impl true
  def message(%__MODULE__{message: message}), do: message
end
