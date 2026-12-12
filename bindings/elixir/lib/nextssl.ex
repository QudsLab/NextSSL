defmodule NextSSL do
  @moduledoc """
  NextSSL (Next Superset Security Library): an open, programmable archive of cryptographic algorithms,
  post-quantum first.

      {:ok, [digest]} = NextSSL.call("hash_with", ["sha3-256", nil, "abc"])
      {:ok, [pk, sk]} = NextSSL.call("kem_keygen", ["ml-kem-768", nil])

  Every C function `nextssl_<name>` is `call("<name>", inputs)`: binary or nil for `const char *`, binary for
  byte inputs, non-negative integer for scalars. Outputs come back in signature order.

  On first use the native library of the same release is downloaded from the GitHub release and checked against
  its SHA256SUMS (`NEXTSSL_CACHE` moves the cache, `NEXTSSL_LIBRARY` names a library of your own).

  Linux and macOS. Early development: not audited, not for production.
  """

  alias NextSSL.{ABI, Error, Native, Nif}

  @err_bad_output_len 10
  @outputs ~w(O P64 P32 PZ)
  @limits %{"U64" => 0xFFFFFFFFFFFFFFFF, "Z" => 0xFFFFFFFFFFFFFFFF, "U32" => 0xFFFFFFFF, "U16" => 0xFFFF}

  @doc "The NextSSL release of this package."
  def version, do: ABI.version()

  @doc "Calls `nextssl_<name>`. Option `copyleft: true` uses the library that also holds the GPL/LGPL algorithms."
  @spec call(String.t(), [binary | nil | non_neg_integer], keyword) ::
          {:ok, [binary | non_neg_integer]} | {:error, Error.t()}
  def call(name, args, opts \\ []) when is_binary(name) and is_list(args) do
    codes = ABI.signature(name) || raise ArgumentError, "nextssl: unknown function nextssl_#{name}"
    inputs = Enum.count(codes, &(&1 not in @outputs))

    if length(args) != inputs do
      raise ArgumentError, "nextssl_#{name}: #{length(args)} argument(s) given, #{inputs} expected"
    end

    attempt(Native.library(opts[:copyleft] == true), name, codes, args, nil)
  end

  @doc "Like `call/3`, but returns the outputs and raises `NextSSL.Error`."
  def call!(name, args, opts \\ []) do
    case call(name, args, opts) do
      {:ok, outs} -> outs
      {:error, e} -> raise e
    end
  end

  @doc "Digest of `data` with a safe/standard hash algorithm."
  def hash!(alg, data), do: hd(call!("hash_with", [alg, nil, data]))

  @doc "Every algorithm of the main library (or of one kind) as JSON text."
  def algorithms_json!(kind \\ nil), do: hd(call!("algorithms_json", [kind]))

  defp attempt(lib, name, codes, args, caps) do
    shape = Enum.map(codes, &class/1)

    case Nif.call(lib, ~c"nextssl_" ++ String.to_charlist(name), shape, slots(name, codes, args, caps || [])) do
      {:error, text} ->
        raise "nextssl_#{name}: #{text}"

      {rc, _text, _outs} when name == "abi_version" ->
        {:ok, [rc]}

      {0, _text, outs} ->
        {:ok, outs}

      {@err_bad_output_len, _text, outs} when caps == nil ->
        kinds = Enum.filter(codes, &(&1 in @outputs))
        attempt(lib, name, codes, args, for({"O", len} <- Enum.zip(kinds, outs), do: max(len, 4096)))

      {rc, text, _outs} ->
        {:error, %Error{code: rc, message: to_string(text || ~c"unknown")}}
    end
  end

  defp slots(_name, [], [], _caps), do: []

  defp slots(name, ["O" | codes], args, caps) do
    {cap, caps} = List.pop_at(caps, 0, 4096)
    [{:o, cap} | slots(name, codes, args, caps)]
  end

  defp slots(name, [code | codes], args, caps) when code in @outputs, do: [{:p, 0} | slots(name, codes, args, caps)]
  defp slots(name, [code | codes], [arg | args], caps), do: [slot(name, code, arg) | slots(name, codes, args, caps)]

  defp slot(_name, "S", nil), do: {:s, nil}

  defp slot(name, "S", text) when is_binary(text) do
    if :binary.match(text, <<0>>) != :nomatch do
      raise ArgumentError, "nextssl_#{name}: a string argument contains a NUL byte"
    end

    {:s, text}
  end

  defp slot(_name, "I", data) when is_binary(data), do: {:i, data}
  defp slot(_name, "I", nil), do: {:i, ""}

  defp slot(name, code, value) do
    limit = @limits[code]

    unless limit && is_integer(value) && value >= 0 && value <= limit do
      raise ArgumentError, "nextssl_#{name}: an argument has the wrong type or is out of range"
    end

    {:u, value}
  end

  # Machine class of each argument: P pointer, L 64-bit, W 32-bit, H 16-bit (c_src/dispatch.h).
  defp class(code) when code in ["U64", "Z"], do: ?L
  defp class("U32"), do: ?W
  defp class("U16"), do: ?H
  defp class(_), do: ?P
end

defmodule NextSSL.Error do
  @moduledoc "A non-zero return code of a NextSSL call."
  defexception [:code, :message]
  @type t :: %__MODULE__{code: integer, message: String.t()}
end

defmodule NextSSL.Nif do
  @moduledoc false
  @on_load :init

  def init, do: :erlang.load_nif(to_charlist(Application.app_dir(:nextssl, "priv/nextssl_nif")), 0)
  def load(_path), do: :erlang.nif_error(:not_loaded)
  def call(_library, _symbol, _shape, _slots), do: :erlang.nif_error(:not_loaded)
end
