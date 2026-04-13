defmodule SymmetricEncryptionEcto.LoaderTest do
  use ExUnit.Case, async: true

  alias SymmetricEncryptionEcto.Loader

  describe "allow_plaintext_enabled?/1" do
    test "true for keyword allow_plaintext: true" do
      assert Loader.allow_plaintext_enabled?(allow_plaintext: true)
    end

    test "true for map opts with atom keys (Ecto parameterized map)" do
      assert Loader.allow_plaintext_enabled?(%{allow_plaintext: true})
    end

    test "false for false, nil, or absent" do
      refute Loader.allow_plaintext_enabled?([])
      refute Loader.allow_plaintext_enabled?(allow_plaintext: false)
      refute Loader.allow_plaintext_enabled?(allow_plaintext: nil)
      refute Loader.allow_plaintext_enabled?(%{allow_plaintext: false})
    end
  end
end
