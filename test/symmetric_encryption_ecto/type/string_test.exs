defmodule SymmetricEncryptionEcto.Type.StringTest do
  use ExUnit.Case, async: true

  alias SymmetricEncryptionEcto.Type.String

  describe "dump and load (strict)" do
    test "string types" do
      value = "My database value"
      fixed_encrypted_value = SymmetricEncryption.fixed_encrypt(value)
      random_encrypted_value = SymmetricEncryption.encrypt(value)
      assert String.dump(value, nil, random_iv: false) == {:ok, fixed_encrypted_value}
      assert String.load(fixed_encrypted_value, nil, random_iv: false) == {:ok, value}
      assert String.load(random_encrypted_value, nil, random_iv: true) == {:ok, value}
      # Random doesn't matter for decrypting
      assert String.load(random_encrypted_value, nil, random_iv: false) == {:ok, value}

      assert String.dump(nil, nil, []) == {:ok, nil}
      assert String.load(nil, nil, []) == {:ok, nil}
      assert String.cast(nil, []) == {:ok, nil}
    end
  end

  describe "allow_plaintext" do
    test "allow_plaintext: true loads cleartext or ciphertext" do
      opts = [random_iv: false, allow_plaintext: true]
      plaintext = "legacy row"
      assert String.load(plaintext, nil, opts) == {:ok, plaintext}

      enc = SymmetricEncryption.fixed_encrypt(plaintext)
      assert String.load(enc, nil, opts) == {:ok, plaintext}
    end

    test "allow_plaintext: nil is strict" do
      plaintext = "legacy row"

      assert_raise ArgumentError, fn ->
        String.load(plaintext, nil, random_iv: false, allow_plaintext: nil)
      end
    end

    test "allow_plaintext: false rejects cleartext column value" do
      plaintext = "not-encrypted-yet"

      assert_raise ArgumentError, fn ->
        String.load(plaintext, nil, random_iv: false, allow_plaintext: false)
      end
    end

    test "dump always encrypts even when allow_plaintext is true on read" do
      opts = [random_iv: false, allow_plaintext: true]
      {:ok, cipher} = String.dump("will-encrypt", nil, opts)
      assert cipher != "will-encrypt"
      assert SymmetricEncryption.encrypted?(cipher)
    end
  end
end
