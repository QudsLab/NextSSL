defmodule NextSSL.Native do
  @moduledoc false
  # Finds the native library of this release, downloading and checking it on first use.

  alias NextSSL.{ABI, Nif}

  def library(copyleft) do
    key = {__MODULE__, copyleft}

    case :persistent_term.get(key, nil) do
      nil ->
        # One process loads, the others wait for it.
        :global.trans({key, self()}, fn ->
          with nil <- :persistent_term.get(key, nil) do
            lib = open(path(copyleft))
            :persistent_term.put(key, lib)
            lib
          end
        end, [node()])

      lib ->
        lib
    end
  end

  defp open(path) do
    case Nif.load(path) do
      {:ok, lib} -> lib
      {:error, text} -> raise "nextssl: cannot load #{path}: #{text}"
    end
  end

  def path(copyleft) do
    case env("NEXTSSL_LIBRARY") do
      nil -> release_path(copyleft)
      own -> own
    end
  end

  defp release_path(copyleft) do
    {plat, lib} = platform()
    key = if copyleft, do: plat <> "-copyleft", else: plat
    dest = Path.join([cache_dir(), ABI.version(), key])
    unless File.regular?(Path.join(dest, "VERIFIED")), do: fetch(key, lib, dest)
    Path.join(dest, lib)
  end

  defp platform do
    cpu =
      case to_string(:erlang.system_info(:system_architecture)) do
        "x86_64" <> _ -> "x64"
        "aarch64" <> _ -> "arm64"
        "arm64" <> _ -> "arm64"
        "arm-apple" <> _ -> "arm64"
        other -> other
      end

    case {:os.type(), cpu} do
      {{:unix, :linux}, c} when c in ["x64", "arm64"] -> {"linux-#{c}", "libnextssl_ffi.so"}
      {{:unix, :darwin}, "arm64"} -> {"macos-arm64", "libnextssl_ffi.dylib"}
      {os, c} -> raise "nextssl #{ABI.version()}: no prebuilt library for #{inspect(os)} #{c}"
    end
  end

  defp env(name) do
    case System.get_env(name) do
      "" -> nil
      v -> v
    end
  end

  defp cache_dir do
    cond do
      dir = env("NEXTSSL_CACHE") -> Path.expand(dir)
      :os.type() == {:unix, :darwin} -> Path.join(System.user_home!(), "Library/Caches/nextssl")
      dir = env("XDG_CACHE_HOME") -> Path.join(dir, "nextssl")
      true -> Path.join(System.user_home!(), ".cache/nextssl")
    end
  end

  defp fetch(key, lib, dest) do
    {:ok, _} = Application.ensure_all_started([:inets, :ssl])
    archive = "nextssl-#{ABI.version()}-#{key}.tar.gz"
    File.mkdir_p!(dest)
    tmp = Path.join(dest, "download-#{System.pid()}.tar.gz")
    sums = Path.join(dest, "SHA256SUMS")

    try do
      download("SHA256SUMS", sums)

      want =
        sums
        |> File.read!()
        |> String.split("\n")
        |> Enum.map(&String.split/1)
        |> Enum.find_value(fn
          [sum, file] -> if String.trim_leading(file, "*") == archive, do: sum
          _ -> nil
        end) || raise "nextssl: #{archive} is not in the release's SHA256SUMS"

      download(archive, tmp)
      got = sha256(tmp)
      if got != want, do: raise("nextssl: #{archive} has SHA-256 #{got}, expected #{want}")
      unpack(tmp, dest, lib) || raise "nextssl: #{archive} holds no #{lib}"
      File.write!(Path.join(dest, "VERIFIED"), want <> "\n")
    after
      File.rm(tmp)
    end
  end

  defp download(file, to) do
    url = String.to_charlist("#{ABI.release_url()}/#{file}")
    agent = String.to_charlist("nextssl-elixir/#{ABI.version()}")

    tls = [
      verify: :verify_peer,
      cacerts: :public_key.cacerts_get(),
      depth: 8,
      customize_hostname_check: [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)]
    ]

    File.rm(to)

    case :httpc.request(:get, {url, [{~c"user-agent", agent}]}, [ssl: tls, connect_timeout: 30_000], stream: String.to_charlist(to)) do
      {:ok, :saved_to_file} -> :ok
      {:ok, {{_, status, _}, _, _}} -> raise "nextssl: download failed (#{status}): #{url}"
      {:error, why} -> raise "nextssl: download failed (#{inspect(why)}): #{url}"
    end
  end

  defp sha256(file) do
    file
    |> File.stream!(1_048_576)
    |> Enum.reduce(:crypto.hash_init(:sha256), &:crypto.hash_update(&2, &1))
    |> :crypto.hash_final()
    |> Base.encode16(case: :lower)
  end

  # ustar: 512-byte headers, name at 0 (100 bytes), octal size at 124, type at 156. Read through the gzip reader
  # of the file module, piece by piece, because the library is several hundred megabytes.
  defp unpack(archive, dest, lib) do
    {:ok, io} = :file.open(archive, [:read, :binary, :raw, :compressed])

    try do
      entries(io, dest, lib, false)
    after
      :file.close(io)
    end
  end

  defp entries(io, dest, lib, found) do
    case :file.read(io, 512) do
      {:ok, <<first, _::binary>> = h} when first != 0 and byte_size(h) == 512 ->
        base = h |> binary_part(0, 100) |> :binary.split(<<0>>) |> hd() |> Path.basename()
        size = h |> binary_part(124, 12) |> String.trim_trailing(<<0>>) |> String.trim() |> String.to_integer(8)
        regular = :binary.at(h, 156) in [?0, 0]

        if regular and base in [lib, "LICENSE", "BUILD_INFO.txt"] do
          part = Path.join(dest, "#{base}.#{System.pid()}")
          File.open!(part, [:write, :binary, :raw], &copy(io, &1, size))
          File.rename!(part, Path.join(dest, base))
        else
          copy(io, nil, size)
        end

        copy(io, nil, rem(512 - rem(size, 512), 512))
        entries(io, dest, lib, found or base == lib)

      {:ok, _} ->
        found

      :eof ->
        found
    end
  end

  defp copy(_io, _out, 0), do: :ok

  defp copy(io, out, left) do
    case :file.read(io, min(left, 1_048_576)) do
      {:ok, data} ->
        if out, do: :ok = :file.write(out, data)
        copy(io, out, left - byte_size(data))

      :eof ->
        raise "nextssl: the archive is cut off"
    end
  end
end
