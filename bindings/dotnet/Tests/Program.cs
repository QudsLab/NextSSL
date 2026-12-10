using QudsLab.NextSSL;

var h = Convert.ToHexString(Nextssl.Hash("sha3-256", "abc"u8.ToArray())).ToLowerInvariant();
if (h != "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532") throw new Exception("sha3-256: " + h);
var kp = Nextssl.Call("kem_keygen", "ml-kem-768", null);
var enc = Nextssl.Call("kem_encaps", "ml-kem-768", null, kp[0]);
var dec = Nextssl.Call("kem_decaps", "ml-kem-768", null, kp[1], enc[0]);
if (!((byte[])dec[0]).SequenceEqual((byte[])enc[1])) throw new Exception("ml-kem-768: shared secrets differ");
try { Nextssl.Hash("no-such-algorithm", []); throw new Exception("unknown algorithm accepted"); } catch (NextsslException) { }
Console.WriteLine($"dotnet ok: {Nextssl.Version} {((byte[])kp[0]).Length} {Nextssl.Algorithms().Count} algorithms");
