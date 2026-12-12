defmodule NextSSLTest do
  use ExUnit.Case

  test "round trip" do
    assert Base.encode16(NextSSL.hash!("sha3-256", "abc"), case: :lower) ==
             "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"

    [pk, sk] = NextSSL.call!("kem_keygen", ["ml-kem-768", nil])
    [ct, ss] = NextSSL.call!("kem_encaps", ["ml-kem-768", nil, pk])
    assert [^ss] = NextSSL.call!("kem_decaps", ["ml-kem-768", nil, sk, ct])
    [x] = NextSSL.call!("xof", ["shake256", nil, "", 5000])
    assert byte_size(x) == 5000
    assert String.starts_with?(Base.encode16(x, case: :lower), "46b9dd2b0ba88d13233b3feb743eeb24")
    assert {:error, %NextSSL.Error{code: code}} = NextSSL.call("hash_with", ["no-such-algorithm", nil, ""])
    assert code != 0
    assert_raise ArgumentError, fn -> NextSSL.hash!("sha3-256" <> <<0>>, "") end
    assert_raise ArgumentError, fn -> NextSSL.call("hash_with", ["sha3-256"]) end
    count = length(String.split(NextSSL.algorithms_json!(), ~s("id"))) - 1
    IO.puts("elixir ok: #{NextSSL.version()} #{byte_size(pk)} #{count} algorithms")
  end
end
