defmodule SymmetricEncryptionEcto.Loader do
  @moduledoc false

  @doc false
  def allow_plaintext_enabled?(opts) do
    case get_opt(opts, :allow_plaintext, false) do
      true -> true
      _ -> false
    end
  end

  defp get_opt(opts, key, default) when is_list(opts), do: Keyword.get(opts, key, default)
  defp get_opt(opts, key, default) when is_map(opts), do: Map.get(opts, key, default)

  @doc false
  def load_string(value, opts) do
    if allow_plaintext_enabled?(opts) do
      load_string_mixed(value)
    else
      {:ok, SymmetricEncryption.Decryptor.decrypt(value)}
    end
  end

  defp load_string_mixed(value) when is_binary(value) do
    cond do
      SymmetricEncryption.encrypted?(value) ->
        decrypt_or_raw(value)

      true ->
        {:ok, value}
    end
  end

  defp decrypt_or_raw(value) do
    try do
      {:ok, SymmetricEncryption.Decryptor.decrypt(value)}
    rescue
      _ -> {:ok, value}
    end
  end

  @doc false
  def load_json(value, opts) do
    if allow_plaintext_enabled?(opts) do
      load_json_mixed(value)
    else
      value
      |> SymmetricEncryption.Decryptor.decrypt()
      |> decode_json()
    end
  end

  defp load_json_mixed(value) when is_binary(value) do
    cond do
      SymmetricEncryption.encrypted?(value) ->
        try do
          value
          |> SymmetricEncryption.Decryptor.decrypt()
          |> decode_json()
        rescue
          _ -> decode_json(value)
        end

      true ->
        decode_json(value)
    end
  end

  defp decode_json(bin) when is_binary(bin) do
    case Jason.decode(bin) do
      {:ok, map} -> {:ok, map}
      {:error, _} -> :error
    end
  end
end
