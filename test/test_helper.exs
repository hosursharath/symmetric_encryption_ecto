ExUnit.start()

defmodule SymmetricEncryptionEctoTest.FakeRepo do
  @moduledoc false
  def one(query) do
    send(self(), {:one, query})
    nil
  end
end
