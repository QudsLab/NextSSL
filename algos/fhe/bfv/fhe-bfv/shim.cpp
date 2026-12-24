// NextSSL shim (not upstream): a small C interface over Microsoft SEAL for BFV (scheme 0) and CKKS (scheme 1) with fixed
// parameters. All randomness comes from a 64-byte seed supplied by the caller: every PRNG SEAL creates is Blake2xb keyed
// with that seed and a counter. No exception leaves this file.
#include "seal/seal.h"
#include <cmath>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

using namespace seal;

namespace
{
    constexpr int NSH_OK = 0;
    constexpr int NSH_BAD = 1;   // upstream rejected an input
    constexpr int NSH_SPACE = 2; // output buffer too small

    class SeedFactory : public UniformRandomGeneratorFactory
    {
    public:
        SeedFactory(const prng_seed_type &seed) : UniformRandomGeneratorFactory(seed)
        {}

    protected:
        std::shared_ptr<UniformRandomGenerator> create_impl(prng_seed_type seed) override
        {
            seed[prng_seed_uint64_count - 1] ^= ++counter_;
            return std::make_shared<Blake2xbPRNG>(seed);
        }

    private:
        std::uint64_t counter_ = 0;
    };

    EncryptionParameters parameters(int scheme, const std::uint8_t *seed)
    {
        const std::size_t n = scheme == 0 ? 4096 : 8192;
        EncryptionParameters parms(scheme == 0 ? scheme_type::bfv : scheme_type::ckks);
        parms.set_poly_modulus_degree(n);
        if (scheme == 0)
        {
            parms.set_coeff_modulus(CoeffModulus::BFVDefault(n));
            parms.set_plain_modulus(PlainModulus::Batching(n, 20));
        }
        else
        {
            parms.set_coeff_modulus(CoeffModulus::Create(n, { 60, 40, 40, 60 }));
        }
        prng_seed_type s{};
        if (seed)
        {
            std::memcpy(s.data(), seed, prng_seed_byte_count);
        }
        parms.set_random_generator(std::make_shared<SeedFactory>(s));
        return parms;
    }

    template <typename T>
    int put(const T &obj, std::uint8_t *out, std::size_t *len)
    {
        const auto need = static_cast<std::size_t>(obj.save_size(compr_mode_type::none));
        if (need > *len)
        {
            return NSH_SPACE;
        }
        *len = static_cast<std::size_t>(
            obj.save(reinterpret_cast<seal_byte *>(out), need, compr_mode_type::none));
        return NSH_OK;
    }

    // Loads and validates an object against the context; the whole input must be consumed.
    template <typename T>
    bool get(const SEALContext &context, T &obj, const std::uint8_t *in, std::size_t len)
    {
        // Wrong or truncated input is refused here, before the upstream throws: wasm32 has no exceptions, a throw stops
        // the module there.
        Serialization::SEALHeader header;
        if (len < sizeof(header))
        {
            return false;
        }
        std::memcpy(&header, in, sizeof(header));
        if (!Serialization::IsValidHeader(header) || header.compr_mode != compr_mode_type::none || header.size != len)
        {
            return false;
        }
        return static_cast<std::size_t>(obj.load(context, reinterpret_cast<const seal_byte *>(in), len)) == len;
    }

    constexpr double NSH_SCALE = 1099511627776.0; // 2^40
} // namespace

extern "C"
{
    int nsh_keygen(
        int scheme, const std::uint8_t *seed, std::uint8_t *sk, std::size_t *skl, std::uint8_t *pk, std::size_t *pkl,
        std::uint8_t *rk, std::size_t *rkl)
    {
        try
        {
            SEALContext context(parameters(scheme, seed));
            KeyGenerator keygen(context);
            PublicKey public_key;
            keygen.create_public_key(public_key);
            RelinKeys relin;
            keygen.create_relin_keys(relin);
            int r = put(keygen.secret_key(), sk, skl);
            if (r == NSH_OK)
            {
                r = put(public_key, pk, pkl);
            }
            if (r == NSH_OK)
            {
                r = put(relin, rk, rkl);
            }
            return r;
        }
        catch (...)
        {
            return NSH_BAD;
        }
    }

    // `values`: BFV takes integers below the plaintext modulus, CKKS takes finite doubles; `count` is at most the slot
    // count and the remaining slots are zero.
    int nsh_encrypt(
        int scheme, const std::uint8_t *seed, const std::uint8_t *pk, std::size_t pkl, const std::uint64_t *ints,
        const double *reals, std::size_t count, std::uint8_t *ct, std::size_t *ctl)
    {
        try
        {
            SEALContext context(parameters(scheme, seed));
            PublicKey public_key;
            if (!get(context, public_key, pk, pkl))
            {
                return NSH_BAD;
            }
            Plaintext plain;
            if (scheme == 0)
            {
                BatchEncoder encoder(context);
                const auto t = context.first_context_data()->parms().plain_modulus().value();
                if (count > encoder.slot_count())
                {
                    return NSH_BAD;
                }
                std::vector<std::uint64_t> v(encoder.slot_count(), 0);
                for (std::size_t i = 0; i < count; i++)
                {
                    if (ints[i] >= t)
                    {
                        return NSH_BAD;
                    }
                    v[i] = ints[i];
                }
                encoder.encode(v, plain);
            }
            else
            {
                CKKSEncoder encoder(context);
                if (count > encoder.slot_count())
                {
                    return NSH_BAD;
                }
                std::vector<double> v(encoder.slot_count(), 0.0);
                for (std::size_t i = 0; i < count; i++)
                {
                    v[i] = reals[i];
                }
                encoder.encode(v, NSH_SCALE, plain);
            }
            Ciphertext cipher;
            Encryptor(context, public_key).encrypt(plain, cipher);
            return put(cipher, ct, ctl);
        }
        catch (...)
        {
            return NSH_BAD;
        }
    }

    // Writes all slots: `count` must equal the slot count (BFV 4096 integers, CKKS 4096 doubles).
    int nsh_decrypt(
        int scheme, const std::uint8_t *sk, std::size_t skl, const std::uint8_t *ct, std::size_t ctl,
        std::uint64_t *ints, double *reals, std::size_t count)
    {
        try
        {
            SEALContext context(parameters(scheme, nullptr));
            SecretKey secret;
            Ciphertext cipher;
            if (!get(context, secret, sk, skl) || !get(context, cipher, ct, ctl))
            {
                return NSH_BAD;
            }
            Decryptor decryptor(context, secret);
            Plaintext plain;
            decryptor.decrypt(cipher, plain);
            if (scheme == 0)
            {
                std::vector<std::uint64_t> v;
                BatchEncoder encoder(context);
                encoder.decode(plain, v);
                if (v.size() != count)
                {
                    return NSH_BAD;
                }
                std::memcpy(ints, v.data(), count * sizeof(v[0]));
            }
            else
            {
                std::vector<double> v;
                CKKSEncoder encoder(context);
                encoder.decode(plain, v);
                if (v.size() != count)
                {
                    return NSH_BAD;
                }
                std::memcpy(reals, v.data(), count * sizeof(v[0]));
            }
            return NSH_OK;
        }
        catch (...)
        {
            return NSH_BAD;
        }
    }

    // op: 0 add, 1 sub, 2 negate (b unused), 3 multiply then relinearize (and rescale for CKKS).
    int nsh_eval(
        int scheme, int op, const std::uint8_t *a, std::size_t al, const std::uint8_t *b, std::size_t bl,
        const std::uint8_t *rk, std::size_t rkl, std::uint8_t *ct, std::size_t *ctl)
    {
        try
        {
            SEALContext context(parameters(scheme, nullptr));
            Evaluator evaluator(context);
            Ciphertext x, y, z;
            if (!get(context, x, a, al) || (op != 2 && !get(context, y, b, bl)))
            {
                return NSH_BAD;
            }
            switch (op)
            {
            case 0:
                evaluator.add(x, y, z);
                break;
            case 1:
                evaluator.sub(x, y, z);
                break;
            case 2:
                evaluator.negate(x, z);
                break;
            case 3: {
                RelinKeys relin;
                if (!get(context, relin, rk, rkl))
                {
                    return NSH_BAD;
                }
                evaluator.multiply(x, y, z);
                evaluator.relinearize_inplace(z, relin);
                if (scheme == 1)
                {
                    evaluator.rescale_to_next_inplace(z);
                }
                break;
            }
            default:
                return NSH_BAD;
            }
            return put(z, ct, ctl);
        }
        catch (...)
        {
            return NSH_BAD;
        }
    }
}
