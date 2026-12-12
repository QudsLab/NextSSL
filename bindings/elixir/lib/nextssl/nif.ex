defmodule NextSSL.Nif do
  @moduledoc false
  @on_load :init

  def init, do: :erlang.load_nif(to_charlist(Application.app_dir(:nextssl, "priv/nextssl_nif")), 0)
  def load(_path), do: :erlang.nif_error(:not_loaded)
  def call(_library, _symbol, _shape, _slots), do: :erlang.nif_error(:not_loaded)
end
