defmodule SymmetricEncryptionEcto.Type.JSONTest do
  use ExUnit.Case, async: true

  alias SymmetricEncryptionEcto.Type.JSON

  test "json types" do
    map = %{"foo" => 1, "bar" => "zulu"}
    json_map = Jason.encode!(map)
    fixed_encrypted_map = SymmetricEncryption.fixed_encrypt(json_map)
    random_encrypted_map = SymmetricEncryption.encrypt(json_map)
    assert JSON.dump(map, nil, random_iv: false) == {:ok, fixed_encrypted_map}
    assert JSON.load(fixed_encrypted_map, nil, random_iv: false) == {:ok, map}
    assert JSON.load(random_encrypted_map, nil, random_iv: true) == {:ok, map}
    # Random doesn't matter for decrypting
    assert JSON.load(random_encrypted_map, nil, random_iv: false) == {:ok, map}

    assert JSON.dump(nil, nil, []) == {:ok, nil}
    assert JSON.load(nil, nil, []) == {:ok, nil}
    assert JSON.cast(nil, []) == {:ok, nil}
  end

  test "allow_plaintext: true loads cleartext JSON or ciphertext" do
    opts = [random_iv: false, allow_plaintext: true]
    json_str = ~s({"foo":1})
    assert JSON.load(json_str, nil, opts) == {:ok, %{"foo" => 1}}

    enc = SymmetricEncryption.fixed_encrypt(json_str)
    assert JSON.load(enc, nil, opts) == {:ok, %{"foo" => 1}}
  end

  test "allow_plaintext: nil is strict" do
    json_str = ~s({"foo":1})

    assert_raise ArgumentError, fn ->
      JSON.load(json_str, nil, random_iv: false, allow_plaintext: nil)
    end
  end
end
