/*
* Botan 3.14.1 Amalgamation
* (C) 1999-2023 The Botan Authors
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_AMALGAMATION_H_
#define BOTAN_AMALGAMATION_H_

#include <array>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <functional>
#include <initializer_list>
#include <iosfwd>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#ifndef BOTAN_ALLOCATOR_HELPERS_H_
#define BOTAN_ALLOCATOR_HELPERS_H_

#ifndef BOTAN_TYPES_H_
#define BOTAN_TYPES_H_

#ifndef BOTAN_API_ANNOTATIONS_H_
#define BOTAN_API_ANNOTATIONS_H_

#ifndef BOTAN_BUILD_INFO_H_
#define BOTAN_BUILD_INFO_H_

/**
* @file  build.h
* @brief Build configuration for Botan 3.14.1
*/

/* NOLINTBEGIN(*-macro-usage,*-macro-to-enum) */

/**
 * @defgroup buildinfo Build Information
 */

/**
 * @ingroup buildinfo
 * @defgroup buildinfo_version Build version information
 * @{
 */

/**
* The major version of the release
*/
#define BOTAN_VERSION_MAJOR 3

/**
* The minor version of the release
*/
#define BOTAN_VERSION_MINOR 14

/**
* The patch version of the release
*/
#define BOTAN_VERSION_PATCH 1

/**
 * Expands to an integer of the form YYYYMMDD if this is an official
 * release, or 0 otherwise. For instance, 2.19.0, which was released
 * on January 19, 2022, has a `BOTAN_VERSION_DATESTAMP` of 20220119.
 *
 * This macro is deprecated; use version_datestamp from version.h
 *
 * TODO(Botan4) remove this
 */
#define BOTAN_VERSION_DATESTAMP 0

/**
 * A string set to the release type
 *
 * This macro is deprecated
 *
 * TODO(Botan4) remove this
 */
#define BOTAN_VERSION_RELEASE_TYPE "unreleased"

/**
 * A macro expanding to a string that is set to a revision identifier
 * corresponding to the source, or "unknown" if this could not be
 * determined. It is set for all official releases.
 *
 * This macro is deprecated; use version_vc_revision from version.h
 *
 * TODO(Botan4) remove this
 */
#define BOTAN_VERSION_VC_REVISION "unknown"

/**
 * A macro expanding to a string that is set at build time using the
 * `--distribution-info` option. It allows a packager of the library
 * to specify any distribution-specific patches. If no value is given
 * at build time, the value is the string "unspecified".
 *
 * This macro is deprecated; use version_distribution_info from version.h
 *
 * TODO(Botan4) remove this
 */
#define BOTAN_DISTRIBUTION_INFO "unspecified"

/**
 * @}
 */

/**
 * @ingroup buildinfo
 * @defgroup buildinfo_configuration Build configurations
 * @{
 */




#ifndef BOTAN_DLL
  #define BOTAN_DLL 
#endif

/* Target identification and feature test macros */




/**
 * @}
 */

/**
 * @ingroup buildinfo
 * @defgroup buildinfo_modules Enabled modules and API versions
 * @{
 */

/*
* Module availability definitions
*/
#define BOTAN_HAS_ASN1 20201106
#define BOTAN_HAS_BIGINT 20240529
#define BOTAN_HAS_HASH 20180112
#define BOTAN_HAS_HEX_CODEC 20131128
#define BOTAN_HAS_KDF 20250528
#define BOTAN_HAS_KDF_BASE 20131128
#define BOTAN_HAS_MAC 20150626
#define BOTAN_HAS_SHA1 20131128
#define BOTAN_HAS_X942_PRF 20131128


/*
* Internal module feature definitions
*
* These macros have been in the past visible in build.h as feature macros
* but in the future these will be only visible in an internal header.
* Applications should not rely on or check for these macros.
*/
#define BOTAN_HAS_BIGINT_MP 20151225
#define BOTAN_HAS_MDX_HASH_FUNCTION 20131128


/**
 * @}
 */

/* NOLINTEND(*-macro-usage,*-macro-to-enum) */

#endif

// NOLINTBEGIN(*-macro-usage)

/**
* Used to annotate API exports which are public and supported.
* These APIs will not be broken/removed unless strictly required for
* functionality or security, and only in new major versions.
* @param maj The major version this public API was released in
* @param min The minor version this public API was released in
*/
#define BOTAN_PUBLIC_API(maj, min) BOTAN_DLL

/**
* Used to annotate API exports which are public, but are now deprecated
* and which will be removed in a future major release.
*/
#define BOTAN_DEPRECATED_API(msg) BOTAN_DEPRECATED(msg) BOTAN_DLL

/**
* Used to annotate API exports which are public and can be used by
* applications if needed, but which are intentionally not documented,
* and which may change incompatibly in a future major version.
*/
#define BOTAN_UNSTABLE_API BOTAN_DLL

/**
* Used to annotate API exports which are exported but only for the
* purposes of testing. They should not be used by applications and
* may be removed or changed without notice.
*/
#define BOTAN_TEST_API BOTAN_DLL

/**
* This is used to mark constructors which are currently not `explicit`
* but which in a future major release be modified as such.
*
* TODO(Botan4) remove this macro and replace with `explicit`
*/
#if defined(__clang_analyzer__) || defined(BOTAN_DISABLE_DEPRECATED_FEATURES)
   #define BOTAN_FUTURE_EXPLICIT explicit
#else
   #define BOTAN_FUTURE_EXPLICIT
#endif

/**
* Used to annotate API exports which are exported but only for the
* purposes of fuzzing. They should not be used by applications and
* may be removed or changed without notice.
*
* They are only exported if the fuzzers are being built
*/
#if defined(BOTAN_FUZZERS_ARE_BEING_BUILT)
   #define BOTAN_FUZZER_API BOTAN_DLL
#else
   #define BOTAN_FUZZER_API
#endif

/*
* Define BOTAN_DEPRECATED
*/
#if !defined(BOTAN_NO_DEPRECATED_WARNINGS) && !defined(BOTAN_AMALGAMATION_H_) && !defined(BOTAN_IS_BEING_BUILT)

   #define BOTAN_DEPRECATED(msg) [[deprecated(msg)]]

   #if defined(__clang__)
      #define BOTAN_DEPRECATED_HEADER(hdr) _Pragma("message \"this header is deprecated\"")
      #define BOTAN_FUTURE_INTERNAL_HEADER(hdr) _Pragma("message \"this header will be made internal in the future\"")
   #elif defined(_MSC_VER)
      #if !defined(BOTAN_STRINGIFY) && !defined(BOTAN_STRINGIFY_2)
         #define BOTAN_STRINGIFY_2(x) #x
         #define BOTAN_STRINGIFY(x) BOTAN_STRINGIFY_2(x)
      #endif
      #define BOTAN_DEPRECATED_HEADER(hdr) \
         __pragma(message(__FILE__ "(" BOTAN_STRINGIFY(__LINE__) "): this header is deprecated"))
      #define BOTAN_FUTURE_INTERNAL_HEADER(hdr) \
         __pragma(message(__FILE__ "(" BOTAN_STRINGIFY(__LINE__) "): this header will be made internal in the future"))
   #elif defined(__GNUC__)
      #define BOTAN_DEPRECATED_HEADER(hdr) _Pragma("GCC warning \"this header is deprecated\"")
      #define BOTAN_FUTURE_INTERNAL_HEADER(hdr) \
         _Pragma("GCC warning \"this header will be made internal in the future\"")
   #endif

#endif

#if !defined(BOTAN_DEPRECATED)
   #define BOTAN_DEPRECATED(msg)
#endif

#if !defined(BOTAN_DEPRECATED_HEADER)
   #define BOTAN_DEPRECATED_HEADER(hdr)
#endif

#if !defined(BOTAN_FUTURE_INTERNAL_HEADER)
   #define BOTAN_FUTURE_INTERNAL_HEADER(hdr)
#endif

#if defined(__clang__)
   #define BOTAN_DIAGNOSTIC_PUSH _Pragma("clang diagnostic push")
   #define BOTAN_DIAGNOSTIC_IGNORE_DEPRECATED_DECLARATIONS \
      _Pragma("clang diagnostic ignored \"-Wdeprecated-declarations\"")
   #define BOTAN_DIAGNOSTIC_IGNORE_INHERITED_VIA_DOMINANCE
   #define BOTAN_DIAGNOSTIC_POP _Pragma("clang diagnostic pop")
#elif defined(__GNUG__)
   #define BOTAN_DIAGNOSTIC_PUSH _Pragma("GCC diagnostic push")
   #define BOTAN_DIAGNOSTIC_IGNORE_DEPRECATED_DECLARATIONS \
      _Pragma("GCC diagnostic ignored \"-Wdeprecated-declarations\"")
   #define BOTAN_DIAGNOSTIC_IGNORE_INHERITED_VIA_DOMINANCE
   #define BOTAN_DIAGNOSTIC_POP _Pragma("GCC diagnostic pop")
#elif defined(_MSC_VER)
   #define BOTAN_DIAGNOSTIC_PUSH __pragma(warning(push))
   #define BOTAN_DIAGNOSTIC_IGNORE_DEPRECATED_DECLARATIONS __pragma(warning(disable : 4996))
   #define BOTAN_DIAGNOSTIC_IGNORE_INHERITED_VIA_DOMINANCE __pragma(warning(disable : 4250))
   #define BOTAN_DIAGNOSTIC_POP __pragma(warning(pop))
#else
   #define BOTAN_DIAGNOSTIC_PUSH
   #define BOTAN_DIAGNOSTIC_IGNORE_DEPRECATED_DECLARATIONS
   #define BOTAN_DIAGNOSTIC_IGNORE_INHERITED_VIA_DOMINANCE
   #define BOTAN_DIAGNOSTIC_POP
#endif

// NOLINTEND(*-macro-usage)

#endif

/**
* MSVC does define __cplusplus but pins it at 199711L, because "legacy".
* Note: There is a compiler switch to enable standard behavior (/Zc:__cplusplus),
*       but we can't control that in downstream applications.
*
* See: https://learn.microsoft.com/en-us/cpp/build/reference/zc-cplusplus
*/
#if defined(_MSVC_LANG)
   #define BOTAN_CPLUSPLUS _MSVC_LANG
#else
   #define BOTAN_CPLUSPLUS __cplusplus
#endif

#if BOTAN_CPLUSPLUS < 202002L
   #error "Botan 3.x requires at least C++20"
#endif

namespace Botan {

/**
* @mainpage Botan Crypto Library API Reference
*
* <dl>
* <dt>Abstract Base Classes<dd>
*        BlockCipher, HashFunction, KDF, MessageAuthenticationCode, RandomNumberGenerator,
*        StreamCipher, SymmetricAlgorithm, AEAD_Mode, Cipher_Mode, XOF
* <dt>Public Key Interface Classes<dd>
*        PK_Key_Agreement, PK_Signer, PK_Verifier, PK_Encryptor, PK_Decryptor, PK_KEM_Encryptor, PK_KEM_Decryptor
* <dt>Authenticated Encryption Modes<dd>
*        @ref Ascon_AEAD128 "Ascon-AEAD128" @ref CCM_Mode "CCM", @ref ChaCha20Poly1305_Mode "ChaCha20Poly1305",
*        @ref EAX_Mode "EAX", @ref GCM_Mode "GCM", @ref OCB_Mode "OCB", @ref SIV_Mode "SIV"
* <dt>Block Ciphers<dd>
*        @ref aria.h "ARIA", @ref aes.h "AES", @ref Blowfish, @ref camellia.h "Camellia", @ref Cascade_Cipher "Cascade",
*        @ref CAST_128 "CAST-128", @ref CAST_128 DES, @ref TripleDES "3DES",
*        @ref GOST_28147_89 "GOST 28147-89", IDEA, Kuznyechik, Lion, Noekeon, SEED, Serpent, SHACAL2, SM4,
*        @ref Threefish_512 "Threefish", Twofish
* <dt>Stream Ciphers<dd>
*        ChaCha, @ref CTR_BE "CTR", OFB, RC4, Salsa20
* <dt>Hash Functions<dd>
*        @ref Ascon_Hash256 "Ascon-Hash256", BLAKE2b, @ref GOST_34_11 "GOST 34.11", @ref Keccak_1600 "Keccak", MD4,
*        MD5, @ref RIPEMD_160 "RIPEMD-160", @ref SHA_1 "SHA-1", @ref SHA_224 "SHA-224", @ref SHA_256 "SHA-256",
*        @ref SHA_384 "SHA-384", @ref SHA_512 "SHA-512", @ref Skein_512 "Skein-512", SM3, Streebog, Whirlpool
* <dt>Non-Cryptographic Checksums<dd>
*        Adler32, CRC24, CRC32
* <dt>Message Authentication Codes<dd>
*        @ref BLAKE2bMAC "BLAKE2b", CMAC, HMAC, KMAC, Poly1305, SipHash, ANSI_X919_MAC
* <dt>Random Number Generators<dd>
*        AutoSeeded_RNG, HMAC_DRBG, Processor_RNG, System_RNG
* <dt>Key Derivation<dd>
*        HKDF, @ref KDF1 "KDF1 (IEEE 1363)", @ref KDF1_18033 "KDF1 (ISO 18033-2)", @ref KDF2 "KDF2 (IEEE 1363)",
*        @ref sp800_108.h "SP800-108", @ref SP800_56C "SP800-56C", @ref PKCS5_PBKDF2 "PBKDF2 (PKCS#5)"
* <dt>Password Hashing<dd>
*        @ref argon2.h "Argon2", @ref scrypt.h "scrypt", @ref bcrypt.h "bcrypt", @ref passhash9.h "passhash9"
* <dt>Public Key Cryptosystems<dd>
*        @ref dlies.h "DLIES", @ref ecies.h "ECIES", @ref elgamal.h "ElGamal",
*        @ref rsa.h "RSA", @ref mceliece.h "McEliece", @ref sm2.h "SM2"
* <dt>Key Encapsulation Mechanisms<dd>
*        @ref cmce.h "Classic McEliece", @ref frodokem.h "FrodoKEM", @ref kyber.h "ML-KEM/Kyber", @ref rsa.h "RSA"
* <dt>Public Key Signature Schemes<dd>
*        @ref dsa.h "DSA", @ref dilithium.h "ML-DSA/Dilithium", @ref ecdsa.h "ECDSA", @ref ecgdsa.h "ECGDSA",
*        @ref eckcdsa.h "ECKCDSA", @ref gost_3410.h "GOST 34.10-2001", @ref hss_lms.h "HSS/LMS", @ref sm2.h "SM2",
         @ref sphincsplus.h "SLH-DSA/SPHINCS+", @ref xmss.h "XMSS"
* <dt>Key Agreement<dd>
*        @ref dh.h "DH", @ref ecdh.h "ECDH"
* <dt>Compression<dd>
*        @ref bzip2.h "bzip2", @ref lzma.h "lzma", @ref zlib.h "zlib"
* <dt>TLS<dd>
*        TLS::Client, TLS::Server, TLS::Policy, TLS::Protocol_Version, TLS::Callbacks, TLS::Ciphersuite,
*        TLS::Session, TLS::Session_Summary, TLS::Session_Manager, Credentials_Manager
* <dt>X.509<dd>
*        X509_Certificate, X509_CRL, X509_CA, Certificate_Extension, PKCS10_Request, X509_Cert_Options,
*        Certificate_Store, Certificate_Store_In_SQL, Certificate_Store_In_SQLite
* <dt>eXtendable Output Functions<dd>
*        @ref Ascon_XOF128 "Ascon-XOF128", @ref SHAKE_XOF "SHAKE"
* </dl>
*/

using std::int32_t;
using std::int64_t;
using std::size_t;
using std::uint16_t;
using std::uint32_t;
using std::uint64_t;
using std::uint8_t;

#if !defined(BOTAN_IS_BEING_BUILT)
/*
* These typedefs are no longer used within the library headers
* or code. They are kept only for compatibility with software
* written against older versions.
*/

/// Unsigned 8 bit integer; retained for compatibility with older versions
using byte = std::uint8_t;

/// Unsigned 16 bit integer; retained for compatibility with older versions
using u16bit = std::uint16_t;

/// Unsigned 32 bit integer; retained for compatibility with older versions
using u32bit = std::uint32_t;

/// Unsigned 64 bit integer; retained for compatibility with older versions
using u64bit = std::uint64_t;

/// Signed 32 bit integer; retained for compatibility with older versions
using s32bit = std::int32_t;
#endif

/// True if this target has native 64 bit registers
static constexpr bool HasNative64BitRegisters = sizeof(void*) >= 8;

/// The native machine word, used as the limb type for multiprecision integers
using word = std::conditional_t<HasNative64BitRegisters, std::uint64_t, uint32_t>;

#if defined(__SIZEOF_INT128__)
   #define BOTAN_TARGET_HAS_NATIVE_UINT128

/// Unsigned 128 bit integer, only available if the compiler supports it
// GCC complains if this isn't marked with __extension__
__extension__ typedef unsigned __int128 uint128_t;
#endif

/*
* Should this assert fail on your system please contact the developers
* for assistance in porting.
*/
static_assert(sizeof(std::size_t) == 8 || sizeof(std::size_t) == 4, "This platform has an unexpected size for size_t");

/**
* How much to allocate for a buffer of no particular size
*/
constexpr size_t DefaultBufferSize = 4096;

}  // namespace Botan

#endif

namespace Botan {

/*
* Define BOTAN_MALLOC_FN
*/
#if defined(__clang__) || defined(__GNUG__)
   #define BOTAN_MALLOC_FN __attribute__((malloc))
#elif defined(_MSC_VER)
   #define BOTAN_MALLOC_FN __declspec(restrict)
#else
   #define BOTAN_MALLOC_FN
#endif

/**
* Allocate a memory buffer by some method. This should only be used for
* primitive types (uint8_t, uint32_t, etc).
*
* @param elems the number of elements
* @param elem_size the size of each element
* @return pointer to allocated and zeroed memory, or throw std::bad_alloc on failure
*/
BOTAN_PUBLIC_API(2, 3) BOTAN_MALLOC_FN void* allocate_memory(size_t elems, size_t elem_size);

/**
* Free a pointer returned by allocate_memory
* @param p the pointer returned by allocate_memory
* @param elems the number of elements, as passed to allocate_memory
* @param elem_size the size of each element, as passed to allocate_memory
*/
BOTAN_PUBLIC_API(2, 3) void deallocate_memory(void* p, size_t elems, size_t elem_size);

/**
* Ensure the allocator is initialized
*/
void BOTAN_UNSTABLE_API initialize_allocator();

/**
* Initializes the allocator as a side effect of construction
*
* Declare a static instance in a translation unit to ensure the allocator
* is initialized before any other static initialization in that unit.
*/
class Allocator_Initializer final {
   public:
      /// Initialize the allocator
      Allocator_Initializer() { initialize_allocator(); }
};

}  // namespace Botan

#endif
#ifndef BOTAN_ASN1_OBJECT_TYPES_H_
#define BOTAN_ASN1_OBJECT_TYPES_H_

#ifndef BOTAN_EXCEPTION_H_
#define BOTAN_EXCEPTION_H_


namespace Botan {

/**
* Different types of errors that might occur
*/
enum class ErrorType : uint16_t {
   /** Some unknown error */
   Unknown = 1,
   /** An error while calling a system interface */
   SystemError = 2,
   /** An operation seems valid, but not supported by the current version */
   NotImplemented = 3,
   /** Memory allocation failure */
   OutOfMemory = 4,
   /** An internal error occurred */
   InternalError = 5,
   /** An I/O error occurred */
   IoError = 6,

   /** Invalid object state */
   InvalidObjectState = 100,
   /** A key was not set on an object when this is required */
   KeyNotSet = 101,
   /** The application provided an argument which is invalid */
   InvalidArgument = 102,
   /** A key with invalid length was provided */
   InvalidKeyLength = 103,
   /** A nonce with invalid length was provided */
   InvalidNonceLength = 104,
   /** An object type was requested but cannot be found */
   LookupError = 105,
   /** Encoding a message or datum failed */
   EncodingFailure = 106,
   /** Decoding a message or datum failed */
   DecodingFailure = 107,
   /** A TLS error (error_code will be the alert type) */
   TLSError = 108,
   /** An error during an HTTP operation */
   HttpError = 109,
   /** A message with an invalid authentication tag was detected */
   InvalidTag = 110,
   /** An error during Roughtime validation */
   RoughtimeError = 111,

   /** An error when interacting with CommonCrypto API */
   CommonCryptoError = 201,
   /** An error when interacting with a PKCS11 device */
   Pkcs11Error = 202,
   /** An error when interacting with a TPM device */
   TPMError = 203,
   /** An error when interacting with a database */
   DatabaseError = 204,

   /** An error when interacting with zlib */
   ZlibError = 300,
   /** An error when interacting with bzip2 */
   Bzip2Error = 301,
   /** An error when interacting with lzma */
   LzmaError = 302,

};

//! \brief Convert an ErrorType to string
std::string BOTAN_PUBLIC_API(2, 11) to_string(ErrorType type);

/**
* Base class for all exceptions thrown by the library
*/
class BOTAN_PUBLIC_API(2, 0) Exception : public std::exception {
   public:
      /**
      * Return a descriptive string which is hopefully comprehensible to
      * a developer. It will likely not be useful for an end user.
      *
      * The string has no particular format, and the content of exception
      * messages may change from release to release. Thus the main use of this
      * function is for logging or debugging.
      */
      const char* what() const noexcept override { return m_msg.c_str(); }

      /**
      * Return the "type" of error which occurred.
      */
      virtual ErrorType error_type() const noexcept { return ErrorType::Unknown; }

      /**
      * Return an error code associated with this exception, or otherwise 0.
      *
      * The domain of this error varies depending on the source, for example on
      * POSIX systems it might be errno, while on a Windows system it might be
      * the result of GetLastError or WSAGetLastError.
      */
      virtual int error_code() const noexcept { return 0; }

      /**
      * Avoid throwing base Exception, use a subclass
      */
      explicit Exception(std::string_view msg);

      /**
      * Avoid throwing base Exception, use a subclass
      */
      Exception(const char* prefix, std::string_view msg);

      /**
      * Avoid throwing base Exception, use a subclass
      */
      Exception(std::string_view msg, const std::exception& e);

   private:
      std::string m_msg;
};

/**
* An invalid argument was provided to an API call.
*/
class BOTAN_PUBLIC_API(2, 0) Invalid_Argument : public Exception {
   public:
      /**
      * Create a Invalid_Argument exception
      * @param msg a description of the problem
      */
      explicit Invalid_Argument(std::string_view msg);

      /**
      * Create a Invalid_Argument exception
      * @param msg a description of the problem
      * @param where the API call which received the invalid argument
      */
      explicit Invalid_Argument(std::string_view msg, std::string_view where);

      /**
      * Create a Invalid_Argument exception
      * @param msg a description of the problem
      * @param e the exception which caused this one
      */
      Invalid_Argument(std::string_view msg, const std::exception& e);

      /**
      * Return the error type of this exception
      * @return the error type of this exception
      */
      ErrorType error_type() const noexcept override { return ErrorType::InvalidArgument; }
};

/**
* An invalid/unknown field name was passed to Public_Key::get_int_field
*/
class BOTAN_PUBLIC_API(3, 0) Unknown_PK_Field_Name final : public Invalid_Argument {
   public:
      /**
      * Create a Unknown_PK_Field_Name exception
      * @param algo_name the name of the key algorithm
      * @param field_name the unknown field which was requested
      */
      Unknown_PK_Field_Name(std::string_view algo_name, std::string_view field_name);
};

/**
* An invalid key length was used
*/
class BOTAN_PUBLIC_API(2, 0) Invalid_Key_Length final : public Invalid_Argument {
   public:
      /**
      * Create a Invalid_Key_Length exception
      * @param name the name of the algorithm which rejected the key
      * @param length the invalid key length in bytes
      */
      Invalid_Key_Length(std::string_view name, size_t length);

      /**
      * Return the error type of this exception
      * @return the error type of this exception
      */
      ErrorType error_type() const noexcept override { return ErrorType::InvalidKeyLength; }
};

/**
* An invalid nonce length was used
*/
class BOTAN_PUBLIC_API(2, 0) Invalid_IV_Length final : public Invalid_Argument {
   public:
      /**
      * Create a Invalid_IV_Length exception
      * @param mode the name of the mode which rejected the nonce
      * @param bad_len the invalid nonce length in bytes
      */
      Invalid_IV_Length(std::string_view mode, size_t bad_len);

      /**
      * Return the error type of this exception
      * @return the error type of this exception
      */
      ErrorType error_type() const noexcept override { return ErrorType::InvalidNonceLength; }
};

/**
* Invalid_Algorithm_Name Exception
*/
class BOTAN_PUBLIC_API(2, 0) Invalid_Algorithm_Name final : public Invalid_Argument {
   public:
      /**
      * Create a Invalid_Algorithm_Name exception
      * @param name the algorithm name which could not be parsed
      */
      explicit Invalid_Algorithm_Name(std::string_view name);
};

/**
* Encoding_Error Exception
*/
class BOTAN_PUBLIC_API(2, 0) Encoding_Error final : public Exception {
   public:
      /**
      * Create a Encoding_Error exception
      * @param name a description of the encoding which failed
      */
      explicit Encoding_Error(std::string_view name);

      /**
      * Return the error type of this exception
      * @return the error type of this exception
      */
      ErrorType error_type() const noexcept override { return ErrorType::EncodingFailure; }
};

/**
* A decoding error occurred.
*/
class BOTAN_PUBLIC_API(2, 0) Decoding_Error : public Exception {
   public:
      /**
      * Create a Decoding_Error exception
      * @param name a description of the decoding which failed
      */
      explicit Decoding_Error(std::string_view name);

      /**
      * Create a Decoding_Error exception
      * @param category the kind of object being decoded
      * @param err a description of the problem
      */
      Decoding_Error(std::string_view category, std::string_view err);

      /**
      * Create a Decoding_Error exception
      * @param msg a description of the problem
      * @param e the exception which caused this one
      */
      Decoding_Error(std::string_view msg, const std::exception& e);

      /**
      * Return the error type of this exception
      * @return the error type of this exception
      */
      ErrorType error_type() const noexcept override { return ErrorType::DecodingFailure; }
};

/**
* Invalid state was encountered. A request was made on an object while the
* object was in a state where the operation cannot be performed.
*/
class BOTAN_PUBLIC_API(2, 0) Invalid_State : public Exception {
   public:
      /**
      * Create a Invalid_State exception
      * @param err a description of the invalid state
      */
      explicit Invalid_State(std::string_view err) : Exception(err) {}

      /**
      * Return the error type of this exception
      * @return the error type of this exception
      */
      ErrorType error_type() const noexcept override { return ErrorType::InvalidObjectState; }
};

/**
* A PRNG was called on to produce output while still unseeded
*/
class BOTAN_PUBLIC_API(2, 0) PRNG_Unseeded final : public Invalid_State {
   public:
      /**
      * Create a PRNG_Unseeded exception
      * @param algo the name of the unseeded PRNG
      */
      explicit PRNG_Unseeded(std::string_view algo);
};

/**
* The key was not set on an object. This occurs with symmetric objects where
* an operation which requires the key is called prior to set_key being called.
*/
class BOTAN_PUBLIC_API(2, 4) Key_Not_Set : public Invalid_State {
   public:
      /**
      * Create a Key_Not_Set exception
      * @param algo the name of the algorithm whose key was not set
      */
      explicit Key_Not_Set(std::string_view algo);

      /**
      * Return the error type of this exception
      * @return the error type of this exception
      */
      ErrorType error_type() const noexcept override { return ErrorType::KeyNotSet; }
};

/**
* A request was made for some kind of object which could not be located
*/
class BOTAN_PUBLIC_API(2, 0) Lookup_Error : public Exception {
   public:
      /**
      * Create a Lookup_Error exception
      * @param err a description of the object which was not found
      */
      explicit Lookup_Error(std::string_view err) : Exception(err) {}

      /**
      * Create a Lookup_Error exception
      * @param type the kind of object which was requested
      * @param algo the algorithm name which was requested
      * @param provider the provider which was requested, if any
      */
      Lookup_Error(std::string_view type, std::string_view algo, std::string_view provider = "");

      /**
      * Return the error type of this exception
      * @return the error type of this exception
      */
      ErrorType error_type() const noexcept override { return ErrorType::LookupError; }
};

/**
* Algorithm_Not_Found Exception
*
* @warning This exception type will be removed in the future. Instead
* just catch Lookup_Error.
*/
class BOTAN_PUBLIC_API(2, 0) Algorithm_Not_Found final : public Lookup_Error {
   public:
      /**
      * Create a Algorithm_Not_Found exception
      * @param name the algorithm which was not found
      */
      explicit Algorithm_Not_Found(std::string_view name);
};

/**
* Provider_Not_Found is thrown when a specific provider was requested
* but that provider is not available.
*
* @warning This exception type will be removed in the future. Instead
* just catch Lookup_Error.
*/
class BOTAN_PUBLIC_API(2, 0) Provider_Not_Found final : public Lookup_Error {
   public:
      /**
      * Create a Provider_Not_Found exception
      * @param algo the algorithm which was requested
      * @param provider the provider which was not available
      */
      Provider_Not_Found(std::string_view algo, std::string_view provider);
};

/**
* An AEAD or MAC check detected a message modification
*
* In versions before 2.10, Invalid_Authentication_Tag was named
* Integrity_Failure, it was renamed to make its usage more clear.
*/
class BOTAN_PUBLIC_API(2, 0) Invalid_Authentication_Tag final : public Exception {
   public:
      /**
      * Create a Invalid_Authentication_Tag exception
      * @param msg a description of the failure
      */
      explicit Invalid_Authentication_Tag(std::string_view msg);

      /**
      * Return the error type of this exception
      * @return the error type of this exception
      */
      ErrorType error_type() const noexcept override { return ErrorType::InvalidTag; }
};

/**
* For compatibility with older versions
*/
typedef Invalid_Authentication_Tag Integrity_Failure;

/**
* An error occurred while operating on an IO stream
*/
class BOTAN_PUBLIC_API(2, 0) Stream_IO_Error final : public Exception {
   public:
      /**
      * Create a Stream_IO_Error exception
      * @param err a description of the IO failure
      */
      explicit Stream_IO_Error(std::string_view err);

      /**
      * Return the error type of this exception
      * @return the error type of this exception
      */
      ErrorType error_type() const noexcept override { return ErrorType::IoError; }
};

/**
* System_Error
*
* This exception is thrown in the event of an error related to interacting
* with the operating system.
*
* This exception type also (optionally) captures an integer error code eg
* POSIX errno or Windows GetLastError.
*/
class BOTAN_PUBLIC_API(2, 9) System_Error : public Exception {
   public:
      /**
      * Create a System_Error exception
      * @param msg a description of the problem
      */
      explicit System_Error(std::string_view msg) : Exception(msg), m_error_code(0) {}

      /**
      * Create a System_Error exception
      * @param msg a description of the problem
      * @param err_code the operating system error code
      */
      System_Error(std::string_view msg, int err_code);

      /**
      * Return the error type of this exception
      * @return the error type of this exception
      */
      ErrorType error_type() const noexcept override { return ErrorType::SystemError; }

      /**
      * Return the operating system error code associated with this exception
      * @return the operating system error code captured at construction
      */
      int error_code() const noexcept override { return m_error_code; }

   private:
      int m_error_code;
};

/**
* An internal error occurred. If observed, please file a bug.
*/
class BOTAN_PUBLIC_API(2, 0) Internal_Error : public Exception {
   public:
      /**
      * Create a Internal_Error exception
      * @param err a description of the internal error
      */
      explicit Internal_Error(std::string_view err);

      /**
      * Return the error type of this exception
      * @return the error type of this exception
      */
      ErrorType error_type() const noexcept override { return ErrorType::InternalError; }
};

/**
* Not Implemented Exception
*
* This is thrown in the situation where a requested operation is
* logically valid but is not implemented by this version of the library.
*/
class BOTAN_PUBLIC_API(2, 0) Not_Implemented final : public Exception {
   public:
      /**
      * Create a Not_Implemented exception
      * @param err a description of the unimplemented operation
      */
      explicit Not_Implemented(std::string_view err);

      /**
      * Return the error type of this exception
      * @return the error type of this exception
      */
      ErrorType error_type() const noexcept override { return ErrorType::NotImplemented; }
};

/**
* Throw an exception of type E, prefixing the message with the source location
*
* @param file the source file name
* @param line the source line number
* @param func the enclosing function name
* @param args the remaining arguments forwarded to E's constructor
*/
template <typename E, typename... Args>
inline void do_throw_error(const char* file, int line, const char* func, Args... args) {
   throw E(file, line, func, args...);
}

}  // namespace Botan

#endif

namespace Botan {

class BER_Decoder;
class DER_Encoder;
class ASN1_Time;  // in asn1_time.h

/**
* Alias for ASN1_Time, reflecting the name used by the X.509 ASN.1 modules
*/
typedef ASN1_Time X509_Time;

/**
* ASN.1 Class Tags
*/
enum class ASN1_Class : uint32_t /* NOLINT(performance-enum-size) */ {
   Universal = 0b0000'0000,
   Application = 0b0100'0000,
   ContextSpecific = 0b1000'0000,
   Private = 0b1100'0000,

   Constructed = 0b0010'0000,
   ExplicitContextSpecific = Constructed | ContextSpecific,

   NoObject = 0xFF00
};

/**
* ASN.1 Type Tags
*/
enum class ASN1_Type : uint32_t /* NOLINT(performance-enum-size) */ {
   Eoc = 0x00,
   Boolean = 0x01,
   Integer = 0x02,
   BitString = 0x03,
   OctetString = 0x04,
   Null = 0x05,
   ObjectId = 0x06,
   Enumerated = 0x0A,
   Sequence = 0x10,
   Set = 0x11,

   Utf8String = 0x0C,
   NumericString = 0x12,
   PrintableString = 0x13,
   TeletexString = 0x14,
   Ia5String = 0x16,
   VisibleString = 0x1A,
   UniversalString = 0x1C,
   BmpString = 0x1E,

   UtcTime = 0x17,
   GeneralizedTime = 0x18,

   NoObject = 0xFF00,
};

/**
* Return true if the two class tags have any bits in common
*/
inline bool intersects(ASN1_Class x, ASN1_Class y) {
   return (static_cast<uint32_t>(x) & static_cast<uint32_t>(y)) != 0;
}

/**
* Return the bitwise combination of two type tags
*/
inline ASN1_Type operator|(ASN1_Type x, ASN1_Type y) {
   return static_cast<ASN1_Type>(static_cast<uint32_t>(x) | static_cast<uint32_t>(y));
}

/**
* Return the bitwise combination of two class tags
*/
inline ASN1_Class operator|(ASN1_Class x, ASN1_Class y) {
   return static_cast<ASN1_Class>(static_cast<uint32_t>(x) | static_cast<uint32_t>(y));
}

/**
* Combine a type tag and a class tag into a single tagging value
*/
inline uint32_t operator|(ASN1_Type x, ASN1_Class y) {
   return static_cast<uint32_t>(x) | static_cast<uint32_t>(y);
}

/**
* Combine a class tag and a type tag into a single tagging value
*/
inline uint32_t operator|(ASN1_Class x, ASN1_Type y) {
   return static_cast<uint32_t>(x) | static_cast<uint32_t>(y);
}

/**
* Return a descriptive string for an ASN.1 type tag
*/
std::string BOTAN_UNSTABLE_API asn1_tag_to_string(ASN1_Type type);

/**
* Return a descriptive string for an ASN.1 class tag
*/
std::string BOTAN_UNSTABLE_API asn1_class_to_string(ASN1_Class type);

/**
* Basic ASN.1 Object Interface
*/
class BOTAN_PUBLIC_API(2, 0) ASN1_Object {
   public:
      /**
      * Encode whatever this object is into to
      * @param to the DER_Encoder that will be written to
      */
      virtual void encode_into(DER_Encoder& to) const = 0;

      /**
      * Decode whatever this object is from from
      * @param from the BER_Decoder that will be read from
      */
      virtual void decode_from(BER_Decoder& from) = 0;

      /**
      * Return the encoding of this object. This is a convenience
      * method when just one object needs to be serialized. Use
      * DER_Encoder for complicated encodings.
      */
      std::vector<uint8_t> BER_encode() const;

      /**
      * Default constructor
      */
      ASN1_Object() = default;

      /**
      * Copy constructor
      */
      ASN1_Object(const ASN1_Object&) = default;

      /**
      * Copy assignment
      */
      ASN1_Object& operator=(const ASN1_Object&) = default;

      /**
      * Move constructor
      */
      ASN1_Object(ASN1_Object&&) = default;

      /**
      * Move assignment
      */
      ASN1_Object& operator=(ASN1_Object&&) = default;

      virtual ~ASN1_Object() = default;
};

/**
* ASN.1 BIT STRING with explicit unused-bit count.
*/
class BOTAN_PUBLIC_API(3, 13) ASN1_BitString final {
   public:
      /**
      * Create an empty BIT STRING
      */
      ASN1_BitString() = default;

      /**
      * Create a BIT STRING from the given bits
      *
      * @param bytes the bits, without the leading unused-bit count octet
      * @param unused_bits the number of unused bits in the final byte
      *
      * Throws Invalid_Argument if unused_bits is 8 or larger, if unused_bits is
      * non-zero for an empty BIT STRING, or if any of the unused bits are set.
      */
      ASN1_BitString(std::vector<uint8_t> bytes, size_t unused_bits);

      /**
      * Create a BIT STRING from the given bits
      *
      * @param bytes the bits, without the leading unused-bit count octet
      * @param unused_bits the number of unused bits in the final byte
      *
      * Throws Invalid_Argument if unused_bits is 8 or larger, if unused_bits is
      * non-zero for an empty BIT STRING, or if any of the unused bits are set.
      */
      ASN1_BitString(std::span<const uint8_t> bytes, size_t unused_bits);

      /**
      * Return the bits, without the leading unused-bit count octet
      */
      std::span<const uint8_t> bytes() const { return std::span{m_bytes}; }

      /**
      * Return the number of unused bits in the final byte
      */
      size_t unused_bits() const { return m_unused_bits; }

      /**
      * Return the number of significant bits in this BIT STRING
      */
      size_t bit_length() const;

      /**
      * Return the value of a single bit, counting from the most significant bit
      * of the first byte
      *
      * Throws Invalid_Argument if bit is not less than bit_length()
      */
      bool bit_at(size_t bit) const;

   private:
      std::vector<uint8_t> m_bytes;
      size_t m_unused_bits = 0;
};

/**
* BER Encoded Object
*/
class BOTAN_PUBLIC_API(2, 0) BER_Object final {
   public:
      /**
      * Create an unset BER_Object
      */
      BER_Object() = default;

      /**
      * Copy constructor
      */
      BER_Object(const BER_Object& other) = default;

      /**
      * Move constructor
      */
      BER_Object(BER_Object&& other) = default;

      /**
      * Copy assignment
      */
      BER_Object& operator=(const BER_Object& other) = default;

      /**
      * Move assignment
      */
      BER_Object& operator=(BER_Object&& other) = default;

      ~BER_Object();

      /**
      * Return true if this object holds a value, ie if it was not read past the
      * end of the input
      */
      bool is_set() const { return m_type_tag != ASN1_Type::NoObject; }

      /**
      * Return the type and class tags combined into a single value
      */
      uint32_t tagging() const { return type_tag() | class_tag(); }

      /**
      * Return the type tag of this object
      */
      ASN1_Type type_tag() const { return m_type_tag; }

      /**
      * Return the class tag of this object
      */
      ASN1_Class class_tag() const { return m_class_tag; }

      /**
      * Return the type tag of this object, an alias for type_tag()
      */
      ASN1_Type type() const { return m_type_tag; }

      /**
      * Return the class tag of this object, an alias for class_tag()
      */
      ASN1_Class get_class() const { return m_class_tag; }

      /**
      * Return a pointer to the contents of this object, excluding the tag and
      * length header
      */
      const uint8_t* bits() const { return m_value.data(); }

      /**
      * Return the length in bytes of the contents of this object
      */
      size_t length() const { return m_value.size(); }

      /**
      * Return the contents of this object, excluding the tag and length header
      */
      std::span<const uint8_t> data() const { return std::span{m_value}; }

      /**
      * Throw BER_Decoding_Error unless this object has the expected tagging
      *
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      * @param descr a description of the object, used in the exception message
      */
      void assert_is_a(ASN1_Type type_tag, ASN1_Class class_tag, std::string_view descr = "object") const;

      /**
      * Return true if this object has the given tagging
      *
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      */
      bool is_a(ASN1_Type type_tag, ASN1_Class class_tag) const;

      /**
      * Return true if this object has the given tagging
      *
      * @param type_tag the expected type tag, typically a context specific tag number
      * @param class_tag the expected class tag
      */
      bool is_a(int type_tag, ASN1_Class class_tag) const;

   private:
      ASN1_Type m_type_tag = ASN1_Type::NoObject;
      ASN1_Class m_class_tag = ASN1_Class::Universal;
      std::vector<uint8_t> m_value;

      friend class BER_Decoder;

      void set_tagging(ASN1_Type type_tag, ASN1_Class class_tag);

      uint8_t* mutable_bits(size_t length) {
         m_value.resize(length);
         return m_value.data();
      }
};

/*
* ASN.1 Utility Functions
*/
class DataSource;

namespace ASN1 {

/**
* Return the DER tag and length header of a SEQUENCE with the given contents length
* @param contents_len the length in bytes of the SEQUENCE contents
*/
std::vector<uint8_t> der_sequence_header(size_t contents_len);

/**
* Return the contents wrapped in a DER SEQUENCE
* @param val the contents of the SEQUENCE
*/
std::vector<uint8_t> put_in_sequence(const std::vector<uint8_t>& val);

/**
* Return the contents wrapped in a DER SEQUENCE
* @param bits the contents of the SEQUENCE
* @param len the length of bits in bytes
*/
std::vector<uint8_t> put_in_sequence(const uint8_t bits[], size_t len);

/**
* Return the contents of a BER object interpreted as a string
* @param obj the object whose contents are converted
*/
std::string to_string(const BER_Object& obj);

/**
* Heuristics tests; is this object possibly BER?
* @param src a data source that will be peeked at but not modified
*/
bool maybe_BER(DataSource& src);

}  // namespace ASN1

/**
* General BER Decoding Error Exception
*/
class BOTAN_PUBLIC_API(2, 0) BER_Decoding_Error : public Decoding_Error {
   public:
      /**
      * Create a BER decoding error
      * @param err a description of the problem encountered
      */
      explicit BER_Decoding_Error(std::string_view err);
};

/**
* Exception For Incorrect BER Taggings
*/
class BOTAN_PUBLIC_API(2, 0) BER_Bad_Tag final : public BER_Decoding_Error {
   public:
      /**
      * Create a bad tag error
      * @param msg a description of the problem encountered
      * @param tagging the offending tagging value
      */
      BER_Bad_Tag(std::string_view msg, uint32_t tagging);
};

/**
* This class represents ASN.1 object identifiers.
*/
class BOTAN_PUBLIC_API(2, 0) OID final : public ASN1_Object {
   public:
      /**
      * Create an uninitialised OID object
      */
      explicit OID() = default;

      /**
      * Construct an OID from a string.
      * @param str a string in the form "a.b.c" etc., where a,b,c are integers
      *
      * Note: it is currently required that each integer fit into 32 bits
      */
      explicit OID(std::string_view str);

      /**
      * Initialize an OID from a sequence of integer values
      */
      OID(std::initializer_list<uint32_t> init);

      /**
      * Initialize an OID from a vector of integer values
      */
      explicit OID(std::vector<uint32_t>&& init);

      /**
      * Construct an OID from a string.
      * @param str a string in the form "a.b.c" etc., where a,b,c are numbers
      *        or any known OID name (for example "RSA" or "X509v3.SubjectKeyIdentifier")
      */
      static OID from_string(std::string_view str);

      /**
      * Construct an OID from a name
      * @param name any known OID name (for example "RSA" or "X509v3.SubjectKeyIdentifier")
      */
      static std::optional<OID> from_name(std::string_view name);

      /**
      * Register a new OID in the internal table
      */
      static void register_oid(const OID& oid, std::string_view name);

      void encode_into(DER_Encoder& to) const override;
      void decode_from(BER_Decoder& from) override;

      /**
      * Find out whether this OID is empty
      * @return true is no OID value is set
      */
      bool empty() const { return m_id.empty(); }

      /**
      * Find out whether this OID has a value
      * @return true is this OID has a value
      */
      bool has_value() const { return !empty(); }

      /**
      * Get this OID as a dotted-decimal string
      * @return string representing this OID
      */
      std::string to_string() const;

      /**
      * If there is a known name associated with this OID, return that.
      * Otherwise return the result of to_string
      */
      std::string to_formatted_string() const;

      /**
      * If there is a known name associated with this OID, return that.
      * Otherwise return the empty string.
      */
      std::string human_name_or_empty() const;

      /**
      * If there is a known name associated with this OID, return that.
      * Otherwise return nullopt.
      */
      std::optional<std::string> registered_name() const;

      /**
      * Return true if the OID in *this is registered in the internal
      * set of constants as a known OID.
      */
      bool registered_oid() const;

      /**
      * Compare two OIDs.
      * @return true if they are equal, false otherwise
      */
      bool operator==(const OID& other) const { return m_id == other.m_id; }

      /**
      * Return a hash code for this OID
      *
      * This value is only meant as a std::unordered_map hash and
      * can change value from release to release.
      */
      uint64_t hash_code() const;

      /**
      * Check if this OID matches the provided value
      */
      bool matches(std::initializer_list<uint32_t> other) const;

      /**
      * Get this OID as list (vector) of its components.
      * @return vector representing this OID
      */
      BOTAN_DEPRECATED("Do not access the integer values, use eg to_string")
      const std::vector<uint32_t>& get_components() const {
         return m_id;
      }

      /**
      * Get this OID as list (vector) of its components.
      * @return vector representing this OID
      */
      BOTAN_DEPRECATED("Do not access the integer values, use eg to_string")
      const std::vector<uint32_t>& get_id() const {
         return m_id;
      }

   private:
      std::vector<uint32_t> m_id;
};

/**
* Write an OID to a stream, in the format produced by OID::to_string
* @param out the stream to write to
* @param oid the OID to write
* @return the stream
*/
BOTAN_PUBLIC_API(3, 0) std::ostream& operator<<(std::ostream& out, const OID& oid);

/**
* Compare two OIDs.
* @param a the first OID
* @param b the second OID
* @return true if a is not equal to b
*/
inline bool operator!=(const OID& a, const OID& b) {
   return !(a == b);
}

/**
* Compare two OIDs.
* @param a the first OID
* @param b the second OID
* @return true if a is lexicographically smaller than b
*/
BOTAN_PUBLIC_API(2, 0) bool operator<(const OID& a, const OID& b);

/**
* ASN.1 string type
* This class normalizes all inputs to a UTF-8 std::string
*/
class BOTAN_PUBLIC_API(2, 0) ASN1_String final : public ASN1_Object {
   public:
      void encode_into(DER_Encoder& to) const override;
      void decode_from(BER_Decoder& from) override;

      /**
      * Return the string type tag this value was encoded with
      */
      ASN1_Type tagging() const { return m_tag; }

      /**
      * Return the value of this string, converted to UTF-8
      */
      const std::string& value() const { return m_utf8_str; }

      /**
      * Return the length in bytes of the UTF-8 representation of this string
      */
      size_t size() const { return value().size(); }

      /**
      * Return true if this string is empty
      */
      bool empty() const { return m_utf8_str.empty(); }

      /**
      * Return true iff this is a tag for a known string type we can handle.
      */
      static bool is_string_type(ASN1_Type tag);

      /**
      * Compare two strings, ignoring the type tag they were encoded with
      */
      bool operator==(const ASN1_String& other) const { return value() == other.value(); }

      friend bool operator<(const ASN1_String& a, const ASN1_String& b) { return a.value() < b.value(); }

      /**
      * Create a string, tagged as PrintableString if possible and otherwise as
      * Utf8String
      *
      * @param utf8 the value of the string, encoded as UTF-8
      */
      explicit ASN1_String(std::string_view utf8 = "");

      /**
      * Create a string with a specific type tag
      *
      * @param utf8 the value of the string, encoded as UTF-8
      * @param tag the string type tag to encode this value with
      *
      * Throws Invalid_Argument if tag is not a string type that is a subset of
      * UTF-8, or if utf8 is not a valid value for that type.
      */
      ASN1_String(std::string_view utf8, ASN1_Type tag);

   private:
      std::vector<uint8_t> m_data;
      std::string m_utf8_str;
      ASN1_Type m_tag;
};

/**
* Algorithm Identifier
*/
class BOTAN_PUBLIC_API(2, 0) AlgorithmIdentifier final : public ASN1_Object {
   public:
      /**
      * Selects how an absent parameters field is encoded
      */
      enum Encoding_Option : uint8_t { USE_NULL_PARAM, USE_EMPTY_PARAM }; /* NOLINT(*-use-enum-class) */

      void encode_into(DER_Encoder& to) const override;
      void decode_from(BER_Decoder& from) override;

      /**
      * Create an empty AlgorithmIdentifier
      */
      AlgorithmIdentifier() = default;

      /**
      * Create an AlgorithmIdentifier with no parameters
      * @param oid the algorithm OID
      * @param enc whether the empty parameters are encoded as NULL or omitted
      */
      AlgorithmIdentifier(const OID& oid, Encoding_Option enc);

      /**
      * Create an AlgorithmIdentifier with no parameters
      * @param oid_name a name or dotted decimal string identifying the algorithm
      * @param enc whether the empty parameters are encoded as NULL or omitted
      */
      AlgorithmIdentifier(std::string_view oid_name, Encoding_Option enc);

      /**
      * Create an AlgorithmIdentifier
      * @param oid the algorithm OID
      * @param params the DER encoded parameters
      */
      AlgorithmIdentifier(const OID& oid, const std::vector<uint8_t>& params);

      /**
      * Create an AlgorithmIdentifier
      * @param oid_name a name or dotted decimal string identifying the algorithm
      * @param params the DER encoded parameters
      */
      AlgorithmIdentifier(std::string_view oid_name, const std::vector<uint8_t>& params);

      /**
      * Return the algorithm OID
      */
      const OID& oid() const { return m_oid; }

      /**
      * Return the DER encoded parameters, which may be empty
      */
      const std::vector<uint8_t>& parameters() const { return m_parameters; }

      /**
      * Return the algorithm OID
      */
      BOTAN_DEPRECATED("Use AlgorithmIdentifier::oid") const OID& get_oid() const { return m_oid; }

      /**
      * Return the DER encoded parameters, which may be empty
      */
      BOTAN_DEPRECATED("Use AlgorithmIdentifier::parameters") const std::vector<uint8_t>& get_parameters() const {
         return m_parameters;
      }

      /**
      * Return true if the parameters consist of a single DER encoded NULL
      */
      bool parameters_are_null() const;

      /**
      * Return true if the parameters field is absent
      */
      bool parameters_are_empty() const { return m_parameters.empty(); }

      /**
      * Return true if the parameters field is absent or a single DER encoded NULL
      */
      bool parameters_are_null_or_empty() const { return parameters_are_empty() || parameters_are_null(); }

      /**
      * Return true if neither the OID nor the parameters have been set
      */
      bool empty() const { return m_oid.empty() && m_parameters.empty(); }

   private:
      OID m_oid;
      std::vector<uint8_t> m_parameters;
};

/**
* Compare two AlgorithmIdentifiers
*
* @param x the first AlgorithmIdentifier
* @param y the second AlgorithmIdentifier
* @return true if x is equal to y
*/
BOTAN_PUBLIC_API(2, 0) bool operator==(const AlgorithmIdentifier& x, const AlgorithmIdentifier& y);

/**
* Compare two AlgorithmIdentifiers
*
* @param x the first AlgorithmIdentifier
* @param y the second AlgorithmIdentifier
* @return true if x is not equal to y
*/
BOTAN_PUBLIC_API(2, 0) bool operator!=(const AlgorithmIdentifier& x, const AlgorithmIdentifier& y);

}  // namespace Botan

/**
* Specialization of std::hash allowing OIDs to be used as keys in unordered containers
*/
template <>
class std::hash<Botan::OID> {
   public:
      /**
      * Return a hash of the OID; see OID::hash_code
      */
      size_t operator()(const Botan::OID& oid) const noexcept { return static_cast<size_t>(oid.hash_code()); }
};

/*
In 3.11 ASN1_Time was split out to its own header as <chrono> is huge in C++20
However we continue to include this header (when not building the library),
to avoid breaking applications which would expect it to still be available.

TODO(Botan4) remove this
*/
#if defined(BOTAN_AMALGAMATION_H_) || (!defined(BOTAN_IS_BEING_BUILT) && !defined(__clang_analyzer__))
#ifndef BOTAN_ASN1_TIME_TYPE_H_
#define BOTAN_ASN1_TIME_TYPE_H_


namespace Botan {

/**
* Time (GeneralizedTime/UniversalTime)
*/
class BOTAN_PUBLIC_API(2, 0) ASN1_Time final : public ASN1_Object {
   public:
      /// DER encode a ASN1_Time
      void encode_into(DER_Encoder& to) const override;

      // Decode a BER encoded ASN1_Time
      void decode_from(BER_Decoder& from) override;

      /// Return an internal string representation of the time
      std::string to_string() const;

      /// Returns a human friendly string representation of no particular formatting
      std::string readable_string() const;

      /// Return if the time has been set somehow
      bool time_is_set() const;

      /// Return the tag (UtcTime or GeneralizedTime) this time was encoded with
      ASN1_Type tagging() const { return m_tag; }

      ///  Compare this time against another
      int32_t cmp(const ASN1_Time& other) const;

      /// Create an invalid ASN1_Time
      ASN1_Time() = default;

      /// Create an ASN1_Time from seconds since epoch
      static ASN1_Time from_seconds_since_epoch(uint64_t seconds);

      /// Create a ASN1_Time from a time point
      static ASN1_Time from_time_point(const std::chrono::system_clock::time_point& time);

      /// Create a ASN1_Time from a string
      ///
      /// Only the fixed 13 or 15 char RFC 5280 format (eg [YY]YYMMDDHHMMSSZ) is accepted,
      /// tag is set based on the use of 2 or 4 digit year, 2-digit years use the
      /// 1950 breakeven point (see RFC 5280 Section 4.1.2.5.1)
      static ASN1_Time from_string(std::string_view t_spec);

      /// Create a ASN1_Time from a string
      ///
      /// Only the fixed 13 or 15 char RFC 5280 format (eg [YY]YYMMDDHHMMSSZ) is accepted,
      /// based on the provided tag (which must be UtcTime or GeneralizedTime)
      static ASN1_Time from_string(std::string_view t_spec, ASN1_Type tag);

      /// Create a ASN1_Time from a time point
      explicit ASN1_Time(const std::chrono::system_clock::time_point& time) {
         *this = ASN1_Time::from_time_point(time);
      }

      /// Create an ASN1_Time from string
      BOTAN_FUTURE_EXPLICIT ASN1_Time(std::string_view t_spec) { *this = ASN1_Time::from_string(t_spec); }

      /// Create an ASN1_Time from string and a specified tagging (Utc or Generalized)
      ASN1_Time(std::string_view t_spec, ASN1_Type tag) { *this = ASN1_Time::from_string(t_spec, tag); }

      /// Returns a STL timepoint object
      std::chrono::system_clock::time_point to_std_timepoint() const;

      /// Return time since epoch
      uint64_t time_since_epoch() const;

   private:
      ASN1_Time(uint16_t year, uint8_t month, uint8_t day, uint8_t hour, uint8_t minute, uint8_t second, ASN1_Type tag);

      uint16_t m_year = 0;   // range 0-9999
      uint8_t m_month = 0;   // range 1-12
      uint8_t m_day = 0;     // range 1-31
      uint8_t m_hour = 0;    // range 0-23
      uint8_t m_minute = 0;  // range 0-59
      uint8_t m_second = 0;  // range 0-59 (leap seconds not supported)
      ASN1_Type m_tag = ASN1_Type::NoObject;
};

/*
* Comparison Operations
*
* These compare the instants represented, and ignore whether the times were
* tagged as UtcTime or GeneralizedTime.
*/

/**
* Compare two times
* @return true if x is equal to y
*/
BOTAN_PUBLIC_API(2, 0) bool operator==(const ASN1_Time& x, const ASN1_Time& y);

/**
* Compare two times
* @return true if x is not equal to y
*/
BOTAN_PUBLIC_API(2, 0) bool operator!=(const ASN1_Time& x, const ASN1_Time& y);

/**
* Compare two times
* @return true if x is not later than y
*/
BOTAN_PUBLIC_API(2, 0) bool operator<=(const ASN1_Time& x, const ASN1_Time& y);

/**
* Compare two times
* @return true if x is not earlier than y
*/
BOTAN_PUBLIC_API(2, 0) bool operator>=(const ASN1_Time& x, const ASN1_Time& y);

/**
* Compare two times
* @return true if x is earlier than y
*/
BOTAN_PUBLIC_API(2, 0) bool operator<(const ASN1_Time& x, const ASN1_Time& y);

/**
* Compare two times
* @return true if x is later than y
*/
BOTAN_PUBLIC_API(2, 0) bool operator>(const ASN1_Time& x, const ASN1_Time& y);

}  // namespace Botan

#endif
#endif

#endif
#ifndef BOTAN_ASN1_PRINT_H_
#define BOTAN_ASN1_PRINT_H_


namespace Botan {

class BigInt;
class BER_Decoder;

/**
* Format ASN.1 data and call a virtual to format
*/
class BOTAN_PUBLIC_API(2, 4) ASN1_Formatter /* NOLINT(*-special-member-functions) */ {
   public:
      virtual ~ASN1_Formatter() = default;

      /**
      * Create a formatter with the given settings
      *
      * @param print_context_specific if true, try to parse nested context specific data.
      * @param max_depth do not recurse more than this many times. If zero, recursion
      *        is unbounded.
      * @param require_der if true then non-canonical BER data is rejected
      */
      ASN1_Formatter(bool print_context_specific, size_t max_depth, bool require_der = false) :
            m_print_context_specific(print_context_specific), m_max_depth(max_depth), m_require_der(require_der) {}

      /**
      * Format the given ASN.1 data, writing the result to a stream
      *
      * @param out the stream to write the formatted output to
      * @param in the DER or BER encoded data
      * @param len the length of in in bytes
      */
      void print_to_stream(std::ostream& out, const uint8_t in[], size_t len) const;

      /**
      * Return the given ASN.1 data in formatted form
      *
      * @param in the DER or BER encoded data
      * @param len the length of in in bytes
      */
      std::string print(const uint8_t in[], size_t len) const;

      /**
      * Return the given ASN.1 data in formatted form
      *
      * @param vec the DER or BER encoded data
      */
      template <typename Alloc>
      std::string print(const std::vector<uint8_t, Alloc>& vec) const {
         return print(vec.data(), vec.size());
      }

   protected:
      /**
      * This is called for each element
      */
      virtual std::string format(
         ASN1_Type type_tag, ASN1_Class class_tag, size_t level, size_t length, std::string_view value) const = 0;

      /**
      * This is called to format binary elements that we don't know how to
      * convert to a string. The result will be passed as value to format; the
      * tags are included as a hint to aid decoding.
      *
      * TODO(Botan4) change the vector to a span
      */
      virtual std::string format_bin(ASN1_Type type_tag,
                                     ASN1_Class class_tag,
                                     const std::vector<uint8_t>& vec) const = 0;

      /**
      * This is called to format integers
      */
      virtual std::string format_bn(const BigInt& bn) const = 0;

   private:
      void decode(std::ostream& output, BER_Decoder& decoder, size_t level) const;

      const bool m_print_context_specific;
      const size_t m_max_depth;
      const bool m_require_der;
};

/**
* Format ASN.1 data into human readable output. The exact form of the output for
* any particular input is not guaranteed and may change from release to release.
*/
class BOTAN_PUBLIC_API(2, 4) ASN1_Pretty_Printer final : public ASN1_Formatter {
   public:
      /**
      * Create a pretty printer with the given settings
      *
      * @param print_limit strings larger than this are not printed
      * @param print_binary_limit binary strings larger than this are not printed
      * @param print_context_specific if true, try to parse nested context specific data.
      * @param initial_level the initial depth (0 or 1 are the only reasonable values)
      * @param value_column ASN.1 values are lined up at this column in output
      * @param max_depth do not recurse more than this many times. If zero, recursion
      *        is unbounded.
      * @param require_der if true then non-canonical BER data is rejected
      */
      explicit ASN1_Pretty_Printer(size_t print_limit = 4096,
                                   size_t print_binary_limit = 2048,
                                   bool print_context_specific = true,
                                   size_t initial_level = 0,
                                   size_t value_column = 60,
                                   size_t max_depth = 64,
                                   bool require_der = false) :
            ASN1_Formatter(print_context_specific, max_depth, require_der),
            m_print_limit(print_limit),
            m_print_binary_limit(print_binary_limit),
            m_initial_level(initial_level),
            m_value_column(value_column) {}

   private:
      std::string format(
         ASN1_Type type_tag, ASN1_Class class_tag, size_t level, size_t length, std::string_view value) const override;

      std::string format_bin(ASN1_Type type_tag, ASN1_Class class_tag, const std::vector<uint8_t>& vec) const override;

      std::string format_bn(const BigInt& bn) const override;

      const size_t m_print_limit;
      const size_t m_print_binary_limit;
      const size_t m_initial_level;
      const size_t m_value_column;
};

}  // namespace Botan

#endif
#ifndef BOTAN_ASN1_TIME_TYPE_H_
#define BOTAN_ASN1_TIME_TYPE_H_


namespace Botan {

/**
* Time (GeneralizedTime/UniversalTime)
*/
class BOTAN_PUBLIC_API(2, 0) ASN1_Time final : public ASN1_Object {
   public:
      /// DER encode a ASN1_Time
      void encode_into(DER_Encoder& to) const override;

      // Decode a BER encoded ASN1_Time
      void decode_from(BER_Decoder& from) override;

      /// Return an internal string representation of the time
      std::string to_string() const;

      /// Returns a human friendly string representation of no particular formatting
      std::string readable_string() const;

      /// Return if the time has been set somehow
      bool time_is_set() const;

      /// Return the tag (UtcTime or GeneralizedTime) this time was encoded with
      ASN1_Type tagging() const { return m_tag; }

      ///  Compare this time against another
      int32_t cmp(const ASN1_Time& other) const;

      /// Create an invalid ASN1_Time
      ASN1_Time() = default;

      /// Create an ASN1_Time from seconds since epoch
      static ASN1_Time from_seconds_since_epoch(uint64_t seconds);

      /// Create a ASN1_Time from a time point
      static ASN1_Time from_time_point(const std::chrono::system_clock::time_point& time);

      /// Create a ASN1_Time from a string
      ///
      /// Only the fixed 13 or 15 char RFC 5280 format (eg [YY]YYMMDDHHMMSSZ) is accepted,
      /// tag is set based on the use of 2 or 4 digit year, 2-digit years use the
      /// 1950 breakeven point (see RFC 5280 Section 4.1.2.5.1)
      static ASN1_Time from_string(std::string_view t_spec);

      /// Create a ASN1_Time from a string
      ///
      /// Only the fixed 13 or 15 char RFC 5280 format (eg [YY]YYMMDDHHMMSSZ) is accepted,
      /// based on the provided tag (which must be UtcTime or GeneralizedTime)
      static ASN1_Time from_string(std::string_view t_spec, ASN1_Type tag);

      /// Create a ASN1_Time from a time point
      explicit ASN1_Time(const std::chrono::system_clock::time_point& time) {
         *this = ASN1_Time::from_time_point(time);
      }

      /// Create an ASN1_Time from string
      BOTAN_FUTURE_EXPLICIT ASN1_Time(std::string_view t_spec) { *this = ASN1_Time::from_string(t_spec); }

      /// Create an ASN1_Time from string and a specified tagging (Utc or Generalized)
      ASN1_Time(std::string_view t_spec, ASN1_Type tag) { *this = ASN1_Time::from_string(t_spec, tag); }

      /// Returns a STL timepoint object
      std::chrono::system_clock::time_point to_std_timepoint() const;

      /// Return time since epoch
      uint64_t time_since_epoch() const;

   private:
      ASN1_Time(uint16_t year, uint8_t month, uint8_t day, uint8_t hour, uint8_t minute, uint8_t second, ASN1_Type tag);

      uint16_t m_year = 0;   // range 0-9999
      uint8_t m_month = 0;   // range 1-12
      uint8_t m_day = 0;     // range 1-31
      uint8_t m_hour = 0;    // range 0-23
      uint8_t m_minute = 0;  // range 0-59
      uint8_t m_second = 0;  // range 0-59 (leap seconds not supported)
      ASN1_Type m_tag = ASN1_Type::NoObject;
};

/*
* Comparison Operations
*
* These compare the instants represented, and ignore whether the times were
* tagged as UtcTime or GeneralizedTime.
*/

/**
* Compare two times
* @return true if x is equal to y
*/
BOTAN_PUBLIC_API(2, 0) bool operator==(const ASN1_Time& x, const ASN1_Time& y);

/**
* Compare two times
* @return true if x is not equal to y
*/
BOTAN_PUBLIC_API(2, 0) bool operator!=(const ASN1_Time& x, const ASN1_Time& y);

/**
* Compare two times
* @return true if x is not later than y
*/
BOTAN_PUBLIC_API(2, 0) bool operator<=(const ASN1_Time& x, const ASN1_Time& y);

/**
* Compare two times
* @return true if x is not earlier than y
*/
BOTAN_PUBLIC_API(2, 0) bool operator>=(const ASN1_Time& x, const ASN1_Time& y);

/**
* Compare two times
* @return true if x is earlier than y
*/
BOTAN_PUBLIC_API(2, 0) bool operator<(const ASN1_Time& x, const ASN1_Time& y);

/**
* Compare two times
* @return true if x is later than y
*/
BOTAN_PUBLIC_API(2, 0) bool operator>(const ASN1_Time& x, const ASN1_Time& y);

}  // namespace Botan

#endif
#ifndef BOTAN_ASSERTION_CHECKING_H_
#define BOTAN_ASSERTION_CHECKING_H_


BOTAN_FUTURE_INTERNAL_HEADER(assert.h)

namespace Botan {

// NOLINTBEGIN(*-macro-usage)

/**
* Called when an assertion fails
* Throws an Exception object
*/
[[noreturn]] void BOTAN_PUBLIC_API(2, 0)
   assertion_failure(const char* expr_str, const char* assertion_made, const char* func, const char* file, int line);

/**
* Called when an invalid argument is used
* Throws Invalid_Argument
*/
[[noreturn]] void BOTAN_UNSTABLE_API throw_invalid_argument(const char* message, const char* func, const char* file);

#define BOTAN_ARG_CHECK(expr, msg)                               \
   /* NOLINTNEXTLINE(*-avoid-do-while) */                        \
   do {                                                          \
      /* NOLINTNEXTLINE(*-simplify-boolean-expr) */              \
      if(!(expr)) {                                              \
         /* NOLINTNEXTLINE(bugprone-lambda-function-name) */     \
         Botan::throw_invalid_argument(msg, __func__, __FILE__); \
      }                                                          \
   } while(0)

/**
* Called when an invalid state is encountered
* Throws Invalid_State
*/
[[noreturn]] void BOTAN_UNSTABLE_API throw_invalid_state(const char* message, const char* func, const char* file);

#define BOTAN_STATE_CHECK(expr)                                 \
   /* NOLINTNEXTLINE(*-avoid-do-while) */                       \
   do {                                                         \
      /* NOLINTNEXTLINE(*-simplify-boolean-expr) */             \
      if(!(expr)) {                                             \
         /* NOLINTNEXTLINE(bugprone-lambda-function-name) */    \
         Botan::throw_invalid_state(#expr, __func__, __FILE__); \
      }                                                         \
   } while(0)

#define BOTAN_STATE_CHECK_MSG(expr, msg)                      \
   /* NOLINTNEXTLINE(*-avoid-do-while) */                     \
   do {                                                       \
      if(!(expr))                                             \
         Botan::throw_invalid_state(msg, __func__, __FILE__); \
   } while(0)

/**
* Make an assertion
*/
#define BOTAN_ASSERT(expr, assertion_made)                                              \
   /* NOLINTNEXTLINE(*-avoid-do-while) */                                               \
   do {                                                                                 \
      /* NOLINTNEXTLINE(*-simplify-boolean-expr) */                                     \
      if(!(expr)) {                                                                     \
         /* NOLINTNEXTLINE(bugprone-lambda-function-name) */                            \
         Botan::assertion_failure(#expr, assertion_made, __func__, __FILE__, __LINE__); \
      }                                                                                 \
   } while(0)

/**
* Make an assertion
*/
#define BOTAN_ASSERT_NOMSG(expr)                                            \
   /* NOLINTNEXTLINE(*-avoid-do-while) */                                   \
   do {                                                                     \
      /* NOLINTNEXTLINE(*-simplify-boolean-expr) */                         \
      if(!(expr)) {                                                         \
         /* NOLINTNEXTLINE(bugprone-lambda-function-name) */                \
         Botan::assertion_failure(#expr, "", __func__, __FILE__, __LINE__); \
      }                                                                     \
   } while(0)

/**
* Assert that value1 == value2
*/
#define BOTAN_ASSERT_EQUAL(expr1, expr2, assertion_made)                                               \
   /* NOLINTNEXTLINE(*-avoid-do-while) */                                                              \
   do {                                                                                                \
      /* NOLINTNEXTLINE(*-simplify-boolean-expr) */                                                    \
      if((expr1) != (expr2)) {                                                                         \
         /* NOLINTNEXTLINE(bugprone-lambda-function-name) */                                           \
         Botan::assertion_failure(#expr1 " == " #expr2, assertion_made, __func__, __FILE__, __LINE__); \
      }                                                                                                \
   } while(0)

/**
* Assert that expr1 (if true) implies expr2 is also true
*/
#define BOTAN_ASSERT_IMPLICATION(expr1, expr2, msg)                                              \
   /* NOLINTNEXTLINE(*-avoid-do-while) */                                                        \
   do {                                                                                          \
      /* NOLINTNEXTLINE(*-simplify-boolean-expr) */                                              \
      if((expr1) && !(expr2)) {                                                                  \
         /* NOLINTNEXTLINE(bugprone-lambda-function-name) */                                     \
         Botan::assertion_failure(#expr1 " implies " #expr2, msg, __func__, __FILE__, __LINE__); \
      }                                                                                          \
   } while(0)

/**
* Assert that a pointer is not null
*/
#define BOTAN_ASSERT_NONNULL(ptr)                                                         \
   /* NOLINTNEXTLINE(*-avoid-do-while) */                                                 \
   do {                                                                                   \
      if((ptr) == nullptr) {                                                              \
         /* NOLINTNEXTLINE(bugprone-lambda-function-name) */                              \
         Botan::assertion_failure(#ptr " is not null", "", __func__, __FILE__, __LINE__); \
      }                                                                                   \
   } while(0)

#if defined(BOTAN_ENABLE_DEBUG_ASSERTS)

   #define BOTAN_DEBUG_ASSERT(expr) BOTAN_ASSERT_NOMSG(expr)

#else

   #define BOTAN_DEBUG_ASSERT(expr)       \
      do { /* NOLINT(*-avoid-do-while) */ \
      } while(0)

#endif

/**
* Mark variable as unused.
*
* Takes any number of arguments and marks all as unused, for instance
* BOTAN_UNUSED(a); or BOTAN_UNUSED(x, y, z);
*/
template <typename... T>
constexpr void ignore_params([[maybe_unused]] const T&... args) {}

#define BOTAN_UNUSED Botan::ignore_params

/**
* Define Botan::assert_unreachable and BOTAN_ASSERT_UNREACHABLE
*
* This is intended to be used in the same situations as `std::unreachable()`;
* a codepath that (should not) be reachable but where the compiler cannot
* tell that it is unreachable.
*
* Unlike `std::unreachable()`, or equivalent compiler builtins like GCC's
* `__builtin_unreachable`, this function is not UB. By default it will
* throw an exception. If `BOTAN_TERMINATE_ON_ASSERTS` is defined, it will
* instead print a message to stderr and abort.
*
* Due to this difference, and the fact that it is not inlined, calling
* this is significantly more costly than using `std::unreachable`.
*
* @param file the source file the call occurred in
* @param line the source line the call occurred on
*/
[[noreturn]] void BOTAN_UNSTABLE_API assert_unreachable(const char* file, int line);

#define BOTAN_ASSERT_UNREACHABLE() Botan::assert_unreachable(__FILE__, __LINE__)

// NOLINTEND(*-macro-usage)

}  // namespace Botan

#endif
#ifndef BOTAN_BER_DECODER_H_
#define BOTAN_BER_DECODER_H_

#ifndef BOTAN_SECURE_MEMORY_BUFFERS_H_
#define BOTAN_SECURE_MEMORY_BUFFERS_H_


#if !defined(BOTAN_IS_BEING_BUILT) && !defined(BOTAN_DISABLE_DEPRECATED_FEATURES)
   // TODO(Botan4) remove this
   #include <deque>
#endif

namespace Botan {

template <typename T>
#if !defined(_ITERATOR_DEBUG_LEVEL) || _ITERATOR_DEBUG_LEVEL == 0
/*
 * Check exists to prevent someone from doing something that will
 * probably crash anyway (like secure_vector<non_POD_t> where ~non_POD_t
 * deletes a member pointer which was zeroed before it ran).
 * MSVC in debug mode uses non-integral proxy types in container types
 * like std::vector, thus we disable the check there.
 */
   requires std::is_integral_v<T> || std::is_enum_v<T>
#endif

/**
* An allocator which zeroizes memory before releasing it
*
* Restricted to integral and enum types, since a non-trivial destructor
* would run after the object had already been zeroized.
*/
class secure_allocator {

   public:
      /**
      * The type being allocated
      */
      typedef T value_type;

      /**
      * The type used to express allocation sizes
      */
      typedef std::size_t size_type;

      /**
      * Default constructor
      */
      secure_allocator() noexcept = default;

      /**
      * Copy constructor
      */
      secure_allocator(const secure_allocator&) noexcept = default;

      /**
      * Copy assignment
      * @return reference to this
      */
      secure_allocator& operator=(const secure_allocator&) noexcept = default;

      /**
      * Move constructor
      */
      secure_allocator(secure_allocator&&) noexcept = default;

      /**
      * Move assignment
      * @return reference to this
      */
      secure_allocator& operator=(secure_allocator&&) noexcept = default;

      ~secure_allocator() noexcept = default;

      /**
      * Convert an allocator for a different type
      */
      template <typename U>
      explicit secure_allocator(const secure_allocator<U>& /*other*/) noexcept {}

      /**
      * Allocate storage for n objects
      * @param n the number of objects
      * @return a pointer to the allocated storage
      */
      T* allocate(std::size_t n) { return static_cast<T*>(allocate_memory(n, sizeof(T))); }

      /**
      * Zeroize and release storage previously returned by allocate
      * @param p the pointer to release
      * @param n the number of objects p was allocated for
      */
      void deallocate(T* p, std::size_t n) { deallocate_memory(p, n, sizeof(T)); }
};

/**
* Compare two secure allocators
*
* All instances are interchangeable, so this is always true.
* @return always true
*/
template <typename T, typename U>
inline bool operator==(const secure_allocator<T>& /*a*/, const secure_allocator<U>& /*b*/) {
   return true;
}

/**
* Compare two secure allocators
*
* All instances are interchangeable, so this is always false.
* @return always false
*/
template <typename T, typename U>
inline bool operator!=(const secure_allocator<T>& /*a*/, const secure_allocator<U>& /*b*/) {
   return false;
}

template <typename T>
using secure_vector = std::vector<T, secure_allocator<T>>;

#if !defined(BOTAN_IS_BEING_BUILT) && !defined(BOTAN_DISABLE_DEPRECATED_FEATURES)
template <typename T>
using secure_deque = std::deque<T, secure_allocator<T>>;
#endif

// For better compatibility with 1.10 API
template <typename T>
using SecureVector = secure_vector<T>;

/**
* Copy a vector into a secure_vector
* @param in the vector to copy
* @return a secure_vector holding the same contents
*/
template <typename T>
secure_vector<T> lock(const std::vector<T>& in) {
   return secure_vector<T>(in.begin(), in.end());
}

/**
* Copy a secure_vector into an ordinary vector
* @param in the vector to copy
* @return a std::vector holding the same contents
*/
template <typename T>
std::vector<T> unlock(const secure_vector<T>& in) {
   return std::vector<T>(in.begin(), in.end());
}

// TODO(Botan4) remove these += operators entirely

/**
* Append the contents of one vector to another
* @param out the vector to append to
* @param in the vector to append
* @return reference to out
*/
template <typename T, typename Alloc, typename Alloc2>
std::vector<T, Alloc>& operator+=(std::vector<T, Alloc>& out, const std::vector<T, Alloc2>& in) {
   out.insert(out.end(), in.begin(), in.end());
   return out;
}

/**
* Append the contents of a span to a vector
* @param out the vector to append to
* @param in the elements to append
* @return reference to out
*/
template <typename T, typename Alloc>
std::vector<T, Alloc>& operator+=(std::vector<T, Alloc>& out, std::span<const T> in) {
   out.insert(out.end(), in.begin(), in.end());
   return out;
}

/**
* Append a single element to a vector
* @param out the vector to append to
* @param in the element to append
* @return reference to out
*/
template <typename T, typename Alloc>
std::vector<T, Alloc>& operator+=(std::vector<T, Alloc>& out, T in) {
   out.push_back(in);
   return out;
}

/**
* Append a (pointer, length) pair to a vector
* @param out the vector to append to
* @param in the elements to append
* @return reference to out
*/
template <typename T, typename Alloc, typename L>
std::vector<T, Alloc>& operator+=(std::vector<T, Alloc>& out, const std::pair<const T*, L>& in) {
   if(in.second > 0) {
      out.insert(out.end(), in.first, in.first + in.second);
   }
   return out;
}

/**
* Append a (pointer, length) pair to a vector
* @param out the vector to append to
* @param in the elements to append
* @return reference to out
*/
template <typename T, typename Alloc, typename L>
std::vector<T, Alloc>& operator+=(std::vector<T, Alloc>& out, const std::pair<T*, L>& in) {
   if(in.second > 0) {
      out.insert(out.end(), in.first, in.first + in.second);
   }
   return out;
}

/**
* Zeroise the values; length remains unchanged
*
* Note this is not intended for cases where the compiler might elide
* the writes as being without side-effects; use secure_scrub_memory
* for that.
*
* TODO(Botan4): make these not-inlined and only for secure_vector, eg declare
*  void zeroize(secure_vector<uint8_t>& v);
*  void zeroize(secure_vector<uint16_t>& v);
*  void zeroize(secure_vector<uint32_t>& v);
*  void zeroize(secure_vector<uint64_t>& v);
*
* @param vec the vector to zeroise
*/
template <typename T, typename Alloc>
void zeroise(std::vector<T, Alloc>& vec) {
   for(size_t i = 0; i != vec.size(); ++i) {
      vec[i] = static_cast<T>(0);
   }
}

/**
* Zeroise the values then free the memory
*
* TODO(Botan4): make these not-inlined and only for secure_vector, eg declare
*  void zap(secure_vector<uint8_t>& v);
*  void zap(secure_vector<uint16_t>& v);
*  void zap(secure_vector<uint32_t>& v);
*  void zap(secure_vector<uint64_t>& v);
*
* [And maybe rename as well]
*
* @param vec the vector to zeroise and free
*/
template <typename T, typename Alloc>
void zap(std::vector<T, Alloc>& vec) {
   zeroise(vec);
   vec.clear();
   vec.shrink_to_fit();
}

}  // namespace Botan

#endif
#ifndef BOTAN_STRONG_TYPE_HELPERS_H_
#define BOTAN_STRONG_TYPE_HELPERS_H_

#ifndef BOTAN_CONCEPTS_H_
#define BOTAN_CONCEPTS_H_


namespace Botan {

/**
 * Trait that checks whether all of the given types are the same type
 */
template <typename T0 = void, typename... Ts>
struct all_same {
      /// True if every type in Ts is the same as T0
      static constexpr bool value = (std::is_same_v<T0, Ts> && ... && true);
};

template <typename... Ts>
static constexpr bool all_same_v = all_same<Ts...>::value;

namespace detail {

/**
 * Helper type to indicate that a certain type should be automatically
 * detected based on the context.
 */
struct AutoDetect {
      /// This type is a tag only and cannot be instantiated
      constexpr AutoDetect() = delete;
};

}  // namespace detail

namespace concepts {

// TODO: C++20 provides concepts like std::ranges::range or ::sized_range
//       but at the time of this writing clang had not caught up on all
//       platforms. E.g. clang 14 on Xcode does not support ranges properly.

template <typename IterT, typename ContainerT>
concept container_iterator =
   std::same_as<IterT, typename ContainerT::iterator> || std::same_as<IterT, typename ContainerT::const_iterator>;

template <typename PtrT, typename ContainerT>
concept container_pointer =
   std::same_as<PtrT, typename ContainerT::pointer> || std::same_as<PtrT, typename ContainerT::const_pointer>;

template <typename T>
concept container = requires(T a) {
   { a.begin() } -> container_iterator<T>;
   { a.end() } -> container_iterator<T>;
   { a.cbegin() } -> container_iterator<T>;
   { a.cend() } -> container_iterator<T>;
   { a.size() } -> std::same_as<typename T::size_type>;
   typename T::value_type;
};

template <typename T>
concept contiguous_container = container<T> && requires(T a) {
   { a.data() } -> container_pointer<T>;
};

template <typename T>
concept has_empty = requires(T a) {
   { a.empty() } -> std::same_as<bool>;
};

template <typename T>
concept resizable_container = container<T> && requires(T& c, typename T::size_type s) {
   T(s);
   c.resize(s);
};

template <typename T>
concept reservable_container = container<T> && requires(T& c, typename T::size_type s) { c.reserve(s); };

template <typename T>
concept resizable_byte_buffer =
   contiguous_container<T> && resizable_container<T> && std::same_as<typename T::value_type, uint8_t>;

/// The concept of a std::vector<uint8_t> with an arbitrary allocator. In our
/// context, that's usually std::vector<uint8_t> or secure_vector<uint8_t>.
template <typename T>
concept ordinary_byte_vector = std::same_as<T, std::vector<uint8_t, typename T::allocator_type>>;

}  // namespace concepts

}  // namespace Botan

#endif

namespace Botan {

template <typename T, typename Tag, typename... Capabilities>
class Strong;

/**
 * Trait that detects whether the given types are a Strong<> instantiation
 */
template <typename... Ts>
struct is_strong_type : std::false_type {};

/// @copydoc is_strong_type
template <typename... Ts>
struct is_strong_type<Strong<Ts...>> : std::true_type {};

template <typename... Ts>
constexpr bool is_strong_type_v = is_strong_type<std::remove_const_t<Ts>...>::value;

namespace concepts {

template <class T>
concept strong_type = is_strong_type_v<T>;

template <class T>
concept contiguous_strong_type = strong_type<T> && contiguous_container<T>;

template <class T>
concept integral_strong_type = strong_type<T> && std::integral<typename T::wrapped_type>;

template <class T>
concept unsigned_integral_strong_type = strong_type<T> && std::unsigned_integral<typename T::wrapped_type>;

}  // namespace concepts

template <concepts::contiguous_strong_type T>
class StrongSpan;

/**
 * Trait that detects whether the given type is a StrongSpan<> instantiation
 */
template <typename>
struct is_strong_span : std::false_type {};

/// @copydoc is_strong_span
template <typename T>
struct is_strong_span<StrongSpan<T>> : std::true_type {};

template <typename T>
constexpr bool is_strong_span_v = is_strong_span<T>::value;

namespace detail {

/**
 * Resolves to the type wrapped by a strong type, or to T itself if T is
 * not a strong type
 */
template <typename T>
struct wrapped_type_helper {
      /// The resolved type
      using type = T;
};

/// @copydoc wrapped_type_helper
template <concepts::strong_type T>
struct wrapped_type_helper<T> {
      /// The resolved type
      using type = typename T::wrapped_type;
};

}  // namespace detail

/**
 * @brief Extracts the wrapped type from a strong type.
 *
 * If the provided type is not a strong type, it is returned as is.
 *
 * @note This is meant as a helper for generic code that needs to deal with both
 *       wrapped strong types and bare objects. Use the ordinary `::wrapped_type`
 *       declaration if you know that you are dealing with a strong type.
 */
template <typename T>
using strong_type_wrapped_type = typename detail::wrapped_type_helper<std::remove_cvref_t<T>>::type;

/**
 * @brief Generically unwraps a strong type to its underlying type.
 *
 * If the provided type is not a strong type, it is returned as is.
 *
 * @note This is meant as a helper for generic code that needs to deal with both
 *       wrapped strong types and bare objects. Use the ordinary `get()` method
 *       if you know that you are dealing with a strong type.
 *
 * @param t  value to be unwrapped
 * @return   the unwrapped value
 */
template <typename T>
[[nodiscard]] constexpr decltype(auto) unwrap_strong_type(T&& t) {
   if constexpr(!concepts::strong_type<std::remove_cvref_t<T>>) {
      // If the parameter type isn't a strong type, return it as is.
      return std::forward<T>(t);
   } else {
      // Unwrap the strong type and return the underlying value.
      return std::forward<T>(t).get();
   }
}

/**
 * @brief Wraps a value into a caller-defined (strong) type.
 *
 * If the provided object @p t is already of type @p T, it is returned as is.
 *
 * @note This is meant as a helper for generic code that needs to deal with both
 *       wrapped strong types and bare objects. Use the ordinary constructor if
 *       you know that you are dealing with a bare value type.
 *
 * @param t  value to be wrapped
 * @return   the wrapped value
 */
template <typename T, typename ParamT>
   requires std::constructible_from<T, ParamT> ||
            (concepts::strong_type<T> && std::constructible_from<typename T::wrapped_type, ParamT>)
[[nodiscard]] constexpr decltype(auto) wrap_strong_type(ParamT&& t) {
   if constexpr(std::same_as<std::remove_cvref_t<ParamT>, T>) {
      // Noop, if the parameter type already is the desired return type.
      return std::forward<ParamT>(t);
   } else if constexpr(std::constructible_from<T, ParamT>) {
      // Implicit conversion from the parameter type to the return type.
      return T{std::forward<ParamT>(t)};
   } else {
      // Explicitly calling the wrapped type's constructor to support
      // implicit conversions on types that mark their constructors as explicit.
      static_assert(concepts::strong_type<T> && std::constructible_from<typename T::wrapped_type, ParamT>);
      return T{typename T::wrapped_type{std::forward<ParamT>(t)}};
   }
}

}  // namespace Botan

#endif

namespace Botan {

class BigInt;
class DataSource;

/**
* BER Decoding Object
*/
class BOTAN_PUBLIC_API(2, 0) BER_Decoder final {
   public:
      /**
      * Controls what encoding rules the decoder accepts.
      */
      class BOTAN_PUBLIC_API(3, 12) Limits final {
         public:
            /**
            * The default maximum size in bytes of a single decoded object.
            */
            static constexpr size_t DefaultMaxObjectSize = 128 * 1024 * 1024;

            /**
            * Accept only DER encodings
            */
            static Limits DER() { return Limits(false, 0, false, DefaultMaxObjectSize, false); }

            /**
            * Accept non-canonical BER encodings.
            *
            * @param max_nested_indef maximum number of nested indefinite-length encodings accepted
            */
            static Limits BER(size_t max_nested_indef = 16) {
               return Limits(true, max_nested_indef, false, DefaultMaxObjectSize, false);
            }

            /**
            * If true, non-canonical BER encodings are accepted
            */
            bool allow_ber_encoding() const { return m_allow_ber; }

            /**
            * If true, only DER encodings are accepted
            */
            bool require_der_encoding() const { return !allow_ber_encoding(); }

            /**
            * The maximum number of nested indefinite-length encodings accepted
            */
            size_t max_nested_indefinite_length() const { return m_max_nested_indef; }

            /**
            * If true, a standalone EOC marker (one that does not terminate an
            * indefinite-length encoding) is skipped rather than rejected. Some
            * BER producers emit trailing EOC markers; accepting them is needed to
            * parse such data (eg CMS signatures in PDFs). Off by default.
            */
            bool allow_standalone_eoc() const { return m_allow_standalone_eoc; }

            /**
            * The maximum size in bytes of a single decoded object, or nullopt if
            * no object size limit is enforced.
            */
            std::optional<size_t> max_object_size() const { return m_max_object_size; }

            /**
            * If true, a DER component that is explicitly encoded with a value
            * equal to its DEFAULT is rejected (such components must be omitted in
            * DER). Only applies in DER mode and only to fields decoded via
            * decode_default(). Off by default, since Botan and many other
            * implementations emit such components. See decode_default().
            */
            bool reject_default_value_encoding() const { return m_reject_default_value_encoding; }

            /**
            * Return a copy of these limits that tolerates standalone EOC markers.
            * See allow_standalone_eoc().
            */
            Limits with_standalone_eoc_allowed() const {
               Limits copy = *this;
               copy.m_allow_standalone_eoc = true;
               return copy;
            }

            /**
            * Return a copy of these limits with the given maximum object size.
            * A value of nullopt disables the object size limit. See
            * max_object_size().
            */
            Limits with_max_object_size(std::optional<size_t> max_object_size) const {
               Limits copy = *this;
               copy.m_max_object_size = max_object_size;
               return copy;
            }

            /**
            * Return a copy of these limits that rejects DER components encoded
            * equal to their DEFAULT value. See reject_default_value_encoding().
            */
            Limits with_default_value_encoding_rejected() const {
               Limits copy = *this;
               copy.m_reject_default_value_encoding = true;
               return copy;
            }

            /**
            * Compare two sets of limits for equality
            */
            bool operator==(const Limits&) const = default;

         private:
            Limits(bool allow_ber,
                   size_t max_nested_indef,
                   bool allow_standalone_eoc,
                   std::optional<size_t> max_object_size,
                   bool reject_default_value_encoding) :
                  m_allow_ber(allow_ber),
                  m_max_nested_indef(max_nested_indef),
                  m_allow_standalone_eoc(allow_standalone_eoc),
                  m_max_object_size(max_object_size),
                  m_reject_default_value_encoding(reject_default_value_encoding) {}

            bool m_allow_ber;
            size_t m_max_nested_indef;
            bool m_allow_standalone_eoc;
            std::optional<size_t> m_max_object_size;
            bool m_reject_default_value_encoding;
      };

      // TODO(Botan4) have the various Limits arguments default to Limits::DER()

      /**
      * Set up to BER decode the data in buf of length len
      */
      BOTAN_DEPRECATED("Use BER_Decoder(span) constructor")
      BER_Decoder(const uint8_t buf[], size_t len, Limits limits = Limits::BER()) :
            BER_Decoder(std::span{buf, len}, limits) {}

      /**
      * Set up to BER decode the data in buf
      */
      explicit BER_Decoder(std::span<const uint8_t> buf, Limits limits = Limits::BER());

      /**
      * Set up to BER decode the data in src
      */
      explicit BER_Decoder(DataSource& src, Limits limits = Limits::BER());

      /**
      * Set up to BER decode the data in obj
      */
      BOTAN_FUTURE_EXPLICIT BER_Decoder(const BER_Object& obj, Limits limits = Limits::BER()) :
            BER_Decoder(obj.data(), limits) {}

      /**
      * Set up to BER decode the data in obj
      * TODO(Botan4) remove this?
      */
      BOTAN_FUTURE_EXPLICIT BER_Decoder(BER_Object&& obj) : BER_Decoder(std::move(obj), nullptr) {}

      /**
      * Set up to BER decode the data in obj, taking ownership of its contents
      */
      BER_Decoder(BER_Object&& obj, Limits limits);

      BER_Decoder(const BER_Decoder& other) = delete;

      /**
      * Move constructor
      */
      BER_Decoder(BER_Decoder&& other) noexcept;

      BER_Decoder& operator=(const BER_Decoder&) = delete;

      /**
      * Move assignment
      */
      BER_Decoder& operator=(BER_Decoder&&) noexcept;

      /**
      * Returns the limits currently applied to this decoder
      */
      Limits limits() const { return m_limits; }

      /**
      * Get the next object in the data stream.
      * If EOF, returns an object with type NO_OBJECT.
      */
      BER_Object get_next_object();

      /**
      * Get the next object in the data stream, storing it in @p ber
      *
      * If EOF, @p ber is set to an object with type NO_OBJECT.
      */
      BER_Decoder& get_next(BER_Object& ber) {
         ber = get_next_object();
         return (*this);
      }

      /**
      * Peek at the next object without removing it from the stream
      *
      * If an object has been pushed, then it returns that object.
      * Otherwise it reads the next object and pushes it. Thus, a you
      * call peek_next_object followed by push_back without a
      * subsequent read, it will fail.
      */
      const BER_Object& peek_next_object();

      /**
      * Push an object back onto the stream. Throws if another
      * object was previously pushed and has not been subsequently
      * read out.
      */
      void push_back(const BER_Object& obj);

      /**
      * Push an object back onto the stream. Throws if another
      * object was previously pushed and has not been subsequently
      * read out.
      */
      void push_back(BER_Object&& obj);

      /**
      * Return true if there is at least one more item remaining
      */
      bool more_items() const;

      /**
      * Verify the stream is concluded, throws otherwise.
      * Returns (*this)
      */
      BER_Decoder& verify_end();

      /**
      * Verify the stream is concluded, throws otherwise.
      * Returns (*this)
      */
      BER_Decoder& verify_end(std::string_view err_msg);

      /**
      * Discard any data that remains unread
      * Returns (*this)
      */
      BER_Decoder& discard_remaining();

      /**
      * Start decoding a constructed object, returning a decoder for its contents.
      * The returned decoder must be closed with end_cons().
      *
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      */
      BER_Decoder start_cons(ASN1_Type type_tag, ASN1_Class class_tag);

      /**
      * Start decoding a SEQUENCE, returning a decoder for its contents.
      * The returned decoder must be closed with end_cons().
      */
      BER_Decoder start_sequence() { return start_cons(ASN1_Type::Sequence, ASN1_Class::Universal); }

      /**
      * Start decoding a SET, returning a decoder for its contents.
      * The returned decoder must be closed with end_cons().
      */
      BER_Decoder start_set() { return start_cons(ASN1_Type::Set, ASN1_Class::Universal); }

      /**
      * Start decoding an IMPLICIT context specific constructed object, returning
      * a decoder for its contents. The returned decoder must be closed with
      * end_cons().
      *
      * @param tag the expected context specific tag number
      */
      BER_Decoder start_context_specific(uint32_t tag) {
         return start_cons(ASN1_Type(tag), ASN1_Class::ContextSpecific);
      }

      /**
      * Start decoding an EXPLICIT context specific constructed object, returning
      * a decoder for its contents. The returned decoder must be closed with
      * end_cons().
      *
      * @param tag the expected context specific tag number
      */
      BER_Decoder start_explicit_context_specific(uint32_t tag) {
         return start_cons(ASN1_Type(tag), ASN1_Class::ExplicitContextSpecific);
      }

      /**
      * Finish decoding a constructed data, throws if any data remains.
      * Returns the parent of *this (ie the object on which start_cons was called).
      */
      BER_Decoder& end_cons();

      /**
      * Get next object and copy value to POD type
      * Asserts value length is equal to POD type sizeof.
      * Asserts Type tag and optional Class tag according to parameters.
      * Copy value to POD type (struct, union, C-style array, std::array, etc.).
      * @param out POD type reference where to copy object value
      * @param type_tag ASN1_Type enum to assert type on object read
      * @param class_tag ASN1_Type enum to assert class on object read (default: CONTEXT_SPECIFIC)
      * @return this reference
      */
      template <typename T>
      BER_Decoder& get_next_value(T& out, ASN1_Type type_tag, ASN1_Class class_tag = ASN1_Class::ContextSpecific)
         requires std::is_standard_layout_v<T> && std::is_trivial_v<T>
      {
         const BER_Object obj = get_next_value(sizeof(T), type_tag, class_tag);

         std::memcpy(reinterpret_cast<uint8_t*>(&out), obj.bits(), obj.length());

         return (*this);
      }

      /**
      * Save all the bytes remaining in the source
      *
      * @param out_wrapped where the remaining bytes are written
      */
      template <typename T>
         requires concepts::ordinary_byte_vector<strong_type_wrapped_type<T>>
      BER_Decoder& raw_bytes(T& out_wrapped) {
         auto& out = unwrap_strong_type(out_wrapped);
         out.clear();
         uint8_t buf[64];
         while(const size_t got = this->read_bytes(std::span{buf})) {
            out.insert(out.end(), buf, buf + got);
         }
         return (*this);
      }

      /**
      * Decode a BER encoded NULL, throwing if the next object is anything else
      */
      BER_Decoder& decode_null();

      /**
      * Decode a BER encoded BOOLEAN
      */
      BER_Decoder& decode(bool& out) { return decode(out, ASN1_Type::Boolean, ASN1_Class::Universal); }

      /**
      * Decode a small BER encoded INTEGER
      */
      BER_Decoder& decode(size_t& out) { return decode(out, ASN1_Type::Integer, ASN1_Class::Universal); }

      /**
      * Decode a BER encoded INTEGER
      */
      BER_Decoder& decode(BigInt& out) { return decode(out, ASN1_Type::Integer, ASN1_Class::Universal); }

      /**
      * Decode the next object as an OCTET STRING and return its contents
      */
      std::vector<uint8_t> get_next_octet_string() {
         std::vector<uint8_t> out_vec;
         decode(out_vec, ASN1_Type::OctetString);
         return out_vec;
      }

      /**
      * BER decode a BIT STRING or OCTET STRING
      *
      * @param out where the contents are written
      * @param real_type either ASN1_Type::OctetString or ASN1_Type::BitString
      */
      template <typename T>
         requires concepts::ordinary_byte_vector<strong_type_wrapped_type<T>>
      BER_Decoder& decode(T& out, ASN1_Type real_type) {
         return decode(unwrap_strong_type(out), real_type, real_type, ASN1_Class::Universal);
      }

      /**
      * Decode a BIT STRING or OCTET STRING with an IMPLICIT tagging
      *
      * @param v where the contents are written
      * @param real_type either ASN1_Type::OctetString or ASN1_Type::BitString
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      */
      template <typename T>
         requires concepts::ordinary_byte_vector<strong_type_wrapped_type<T>>
      BER_Decoder& decode(T& v,
                          ASN1_Type real_type,
                          ASN1_Type type_tag,
                          ASN1_Class class_tag = ASN1_Class::ContextSpecific) {
         return decode_into_byte_vector(unwrap_strong_type(v), real_type, type_tag, class_tag);
      }

      /**
      * Decode a BOOLEAN with an IMPLICIT tagging
      *
      * @param v where the value is written
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      */
      BER_Decoder& decode(bool& v, ASN1_Type type_tag, ASN1_Class class_tag = ASN1_Class::ContextSpecific);

      /**
      * Decode a small INTEGER with an IMPLICIT tagging
      *
      * @param v where the value is written
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      */
      BER_Decoder& decode(size_t& v, ASN1_Type type_tag, ASN1_Class class_tag = ASN1_Class::ContextSpecific);

      /**
      * Decode an INTEGER with an IMPLICIT tagging
      *
      * @param v where the value is written
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      */
      BER_Decoder& decode(BigInt& v, ASN1_Type type_tag, ASN1_Class class_tag = ASN1_Class::ContextSpecific);

      /**
      * Decode a BIT STRING, retaining the count of unused bits
      *
      * @param out where the value is written
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      */
      BER_Decoder& decode_bitstring(ASN1_BitString& out,
                                    ASN1_Type type_tag = ASN1_Type::BitString,
                                    ASN1_Class class_tag = ASN1_Class::Universal);

      /**
      * Decode a BIT STRING, throwing unless it has no unused bits
      *
      * @param out_wrapped where the bits are written
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      */
      template <typename T>
         requires concepts::ordinary_byte_vector<strong_type_wrapped_type<T>>
      BER_Decoder& decode_octet_aligned_bitstring(T& out_wrapped,
                                                  ASN1_Type type_tag = ASN1_Type::BitString,
                                                  ASN1_Class class_tag = ASN1_Class::Universal) {
         auto& out = unwrap_strong_type(out_wrapped);
         ASN1_BitString bits;
         decode_bitstring(bits, type_tag, class_tag);

         if(bits.unused_bits() != 0) {
            throw Decoding_Error("Expected octet-aligned BIT STRING");
         }

         out.assign(bits.bytes().begin(), bits.bytes().end());
         return (*this);
      }

      /**
      * Decode a BIT STRING that is actually a bit set, such as X.509 KeyUsage
      *
      * The first bit of the encoding becomes the most significant of the @p width
      * bits of @p bits. Throws if more than @p width bits are encoded, or in DER
      * mode if the encoding is not minimal (ie the final bit is unset).
      *
      * @param bits where the bit set is written
      * @param width the number of named bits, at most 64
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      */
      BER_Decoder& decode_named_bitstring(uint64_t& bits,
                                          size_t width,
                                          ASN1_Type type_tag = ASN1_Type::BitString,
                                          ASN1_Class class_tag = ASN1_Class::Universal);

      /**
      * Request an object decode itself from this stream
      *
      * @param obj the object to decode into
      * @param type_tag must be NoObject; implicit tagging is not supported here
      * @param class_tag must be NoObject; implicit tagging is not supported here
      */
      BER_Decoder& decode(ASN1_Object& obj,
                          ASN1_Type type_tag = ASN1_Type::NoObject,
                          ASN1_Class class_tag = ASN1_Class::NoObject);

      /**
      * Decode an integer value which is typed as an octet string
      */
      BER_Decoder& decode_octet_string_bigint(BigInt& b);

      /**
      * Decode a non-negative INTEGER that fits in at most @p T_bytes bytes
      *
      * Throws BER_Decoding_Error if the value is negative or too large.
      *
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      * @param T_bytes the maximum size of the value in bytes, at most 8
      */
      uint64_t decode_constrained_integer(ASN1_Type type_tag, ASN1_Class class_tag, size_t T_bytes);

      /**
      * Decode an INTEGER into an integral type, throwing if it does not fit
      *
      * @param out where the value is written
      */
      template <typename T>
      BER_Decoder& decode_integer_type(T& out) {
         return decode_integer_type<T>(out, ASN1_Type::Integer, ASN1_Class::Universal);
      }

      /**
      * Decode an INTEGER with an IMPLICIT tagging into an integral type,
      * throwing if it does not fit
      *
      * @param out where the value is written
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      */
      template <typename T>
      BER_Decoder& decode_integer_type(T& out, ASN1_Type type_tag, ASN1_Class class_tag = ASN1_Class::ContextSpecific) {
         out = static_cast<T>(decode_constrained_integer(type_tag, class_tag, sizeof(out)));
         return (*this);
      }

      /**
      * Decode an OPTIONAL field, setting @p out to @p default_value if absent
      *
      * @param out where the value is written
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      * @param default_value the value used if the field is not present
      */
      template <typename T>
      BER_Decoder& decode_optional(T& out, ASN1_Type type_tag, ASN1_Class class_tag, const T& default_value = T()) {
         std::optional<T> optval;
         this->decode_optional(optval, type_tag, class_tag);
         out = optval ? *optval : default_value;
         return (*this);
      }

      /**
      * Decode a field carrying an ASN.1 DEFAULT value: if the field is absent
      * @p out is set to @p default_value. Unlike decode_optional this is only
      * for fields with a DEFAULT (not bare OPTIONAL fields): when the decoder is
      * configured with Limits::with_default_value_encoding_rejected() and is in
      * DER mode, a field that is present but equal to @p default_value is
      * rejected, since DER requires such components to be omitted.
      */
      template <typename T>
      BER_Decoder& decode_default(T& out, ASN1_Type type_tag, ASN1_Class class_tag, const T& default_value) {
         std::optional<T> optval;
         this->decode_optional(optval, type_tag, class_tag);
         if(optval.has_value()) {
            if(m_limits.require_der_encoding() && m_limits.reject_default_value_encoding() &&
               *optval == default_value) {
               throw BER_Decoding_Error("DER component encoded with its DEFAULT value");
            }
            out = std::move(*optval);
         } else {
            out = default_value;
         }
         return (*this);
      }

      /**
      * Decode an OPTIONAL field, setting @p optval to nullopt if absent
      *
      * @param optval where the value is written
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      */
      template <typename T>
      BER_Decoder& decode_optional(std::optional<T>& optval, ASN1_Type type_tag, ASN1_Class class_tag);

      /**
      * Decode an OPTIONAL IMPLICIT tagged field, setting @p out to
      * @p default_value if absent
      *
      * @param out where the value is written
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      * @param real_type the type tag the contents should be parsed as
      * @param real_class the class tag the contents should be parsed as
      * @param default_value the value used if the field is not present
      */
      template <typename T>
      BER_Decoder& decode_optional_implicit(T& out,
                                            ASN1_Type type_tag,
                                            ASN1_Class class_tag,
                                            ASN1_Type real_type,
                                            ASN1_Class real_class,
                                            const T& default_value = T());

      /**
      * Decode an OPTIONAL field identified by a context-specific tag number.
      *
      * If the next object is tagged [tag_no] with class @p class_tag, @p fn is
      * invoked to decode it (fn must consume exactly that object). Otherwise the
      * stream is left unchanged and fn is not called.
      *
      * For a SEQUENCE of optional tagged fields that (per DER) appear at most
      * once and in increasing tag order: call this once per field in tag order,
      * then end_cons(), which rejects any unconsumed object (i.e. a duplicate,
      * out-of-order, or unknown-tag field).
      */
      template <typename F>
      BER_Decoder& decode_optional_field(uint32_t tag_no, ASN1_Class class_tag, F&& fn) {
         if(peek_next_object().is_a(tag_no, class_tag)) {
            std::forward<F>(fn)(*this);
         }
         return (*this);
      }

      /**
      * Decode an already-extracted BER_Object as if its tag were
      * `real_type`/`real_class`. Used to consume IMPLICIT-tagged values
      * whose body matches a different universal type (e.g. a
      * context-specific [8] body that should be parsed as an OID).
      */
      template <typename T>
      BER_Decoder& decode_implicit(BER_Object obj, T& out, ASN1_Type real_type, ASN1_Class real_class) {
         obj.set_tagging(real_type, real_class);
         push_back(std::move(obj));
         if constexpr(std::is_base_of_v<ASN1_Object, T>) {
            // The object was re-tagged above; decode_from checks the real tag itself
            return decode(out);
         } else {
            return decode(out, real_type, real_class);
         }
      }

      /**
      * Read the next object, requiring it be tagged `type_tag`/`class_tag`, and
      * decode it as if its tag were `real_type`/`real_class`.
      *
      * @param out where the value is written
      * @param type_tag the expected type tag
      * @param class_tag the expected class tag
      * @param real_type the type tag the contents should be parsed as
      * @param real_class the class tag the contents should be parsed as
      */
      template <typename T>
      BER_Decoder& decode_implicit(
         T& out, ASN1_Type type_tag, ASN1_Class class_tag, ASN1_Type real_type, ASN1_Class real_class) {
         BER_Object obj = get_next_object();
         obj.assert_is_a(type_tag, class_tag);
         return decode_implicit(std::move(obj), out, real_type, real_class);
      }

      /**
      * Decode a constructed object containing a list of homogeneously typed values
      *
      * @param vec where the values are appended
      * @param type_tag the expected type tag of the constructed object
      * @param class_tag the expected class tag of the constructed object
      */
      template <typename T>
      BER_Decoder& decode_list(std::vector<T>& vec,
                               ASN1_Type type_tag = ASN1_Type::Sequence,
                               ASN1_Class class_tag = ASN1_Class::Universal);

      /**
      * Decode a list of homogeneously typed values if one is present
      *
      * @param vec where the values are appended
      * @param type_tag the expected type tag of the constructed object
      * @param class_tag the expected class tag of the constructed object
      * @return true if the list was present
      */
      template <typename T>
      bool decode_optional_list(std::vector<T>& vec,
                                ASN1_Type type_tag = ASN1_Type::Sequence,
                                ASN1_Class class_tag = ASN1_Class::Universal);

      /**
      * Decode a value and throw unless it equals the expected value
      *
      * @param expected the value the encoding must have
      * @param error_msg the message of the exception thrown on a mismatch
      */
      template <typename T>
      BER_Decoder& decode_and_check(const T& expected, std::string_view error_msg) {
         T actual;
         decode(actual);

         if(actual != expected) {
            throw Decoding_Error(error_msg);
         }

         return (*this);
      }

      /**
      * Decode an OPTIONAL string type, clearing @p out if it is absent
      *
      * @param out_wrapped where the contents are written
      * @param real_type the type tag the contents should be parsed as
      * @param expected_tag the expected tag number
      * @param class_tag the expected class tag
      */
      template <typename T>
         requires concepts::ordinary_byte_vector<strong_type_wrapped_type<T>>
      BER_Decoder& decode_optional_string(T& out_wrapped,
                                          ASN1_Type real_type,
                                          uint32_t expected_tag,
                                          ASN1_Class class_tag = ASN1_Class::ContextSpecific) {
         BER_Object obj = get_next_object();
         auto& out = unwrap_strong_type(out_wrapped);

         const ASN1_Type type_tag = static_cast<ASN1_Type>(expected_tag);

         if(obj.is_a(type_tag, class_tag)) {
            if(class_tag == ASN1_Class::ExplicitContextSpecific) {
               BER_Decoder(obj, m_limits).decode(out, real_type).verify_end();
            } else {
               push_back(std::move(obj));
               decode(out, real_type, type_tag, class_tag);
            }
         } else {
            out.clear();
            push_back(std::move(obj));
         }

         return (*this);
      }

      /**
      * Decode an OPTIONAL string type, clearing @p out if it is absent
      *
      * @param out where the contents are written
      * @param real_type the type tag the contents should be parsed as
      * @param expected_tag the expected type tag
      * @param class_tag the expected class tag
      */
      template <typename T>
         requires concepts::ordinary_byte_vector<strong_type_wrapped_type<T>>
      BER_Decoder& decode_optional_string(T& out,
                                          ASN1_Type real_type,
                                          ASN1_Type expected_tag,
                                          ASN1_Class class_tag = ASN1_Class::ContextSpecific) {
         return decode_optional_string(out, real_type, static_cast<uint32_t>(expected_tag), class_tag);
      }

      /**
      * Decode an OPTIONAL BIT STRING with no unused bits, clearing @p out if it
      * is absent
      *
      * @param out_wrapped where the bits are written
      * @param expected_tag the expected tag number
      * @param class_tag the expected class tag
      */
      template <typename T>
         requires concepts::ordinary_byte_vector<strong_type_wrapped_type<T>>
      BER_Decoder& decode_optional_octet_aligned_bitstring(T& out_wrapped,
                                                           uint32_t expected_tag,
                                                           ASN1_Class class_tag = ASN1_Class::ContextSpecific) {
         BER_Object obj = get_next_object();
         auto& out = unwrap_strong_type(out_wrapped);

         const ASN1_Type type_tag = static_cast<ASN1_Type>(expected_tag);

         if(obj.is_a(type_tag, class_tag)) {
            if(class_tag == ASN1_Class::ExplicitContextSpecific) {
               BER_Decoder(obj, m_limits).decode_octet_aligned_bitstring(out).verify_end();
            } else {
               push_back(std::move(obj));
               decode_octet_aligned_bitstring(out, type_tag, class_tag);
            }
         } else {
            out.clear();
            push_back(std::move(obj));
         }

         return (*this);
      }

      /**
      * Decode an OPTIONAL BIT STRING with no unused bits, clearing @p out if it
      * is absent
      *
      * @param out where the bits are written
      * @param expected_tag the expected type tag
      * @param class_tag the expected class tag
      */
      template <typename T>
         requires concepts::ordinary_byte_vector<strong_type_wrapped_type<T>>
      BER_Decoder& decode_optional_octet_aligned_bitstring(T& out,
                                                           ASN1_Type expected_tag,
                                                           ASN1_Class class_tag = ASN1_Class::ContextSpecific) {
         return decode_optional_octet_aligned_bitstring(out, static_cast<uint32_t>(expected_tag), class_tag);
      }

      ~BER_Decoder();

   private:
      BER_Decoder(BER_Object&& obj, BER_Decoder* parent);

      std::optional<uint8_t> read_next_byte();

      size_t read_bytes(std::span<uint8_t> out);

      BER_Object get_next_value(size_t sizeofT, ASN1_Type type_tag, ASN1_Class class_tag);

      BER_Decoder& decode_into_byte_vector(std::vector<uint8_t>& v,
                                           ASN1_Type real_type,
                                           ASN1_Type type_tag,
                                           ASN1_Class class_tag = ASN1_Class::ContextSpecific);

      BER_Decoder& decode_into_byte_vector(secure_vector<uint8_t>& v,
                                           ASN1_Type real_type,
                                           ASN1_Type type_tag,
                                           ASN1_Class class_tag = ASN1_Class::ContextSpecific);

      Limits m_limits;
      BER_Decoder* m_parent = nullptr;
      BER_Object m_pushed;
      // either m_data_src.get() or an unowned pointer
      DataSource* m_source;
      std::unique_ptr<DataSource> m_data_src;
};

/**
* Decode an OPTIONAL or DEFAULT element
*/
template <typename T>
BER_Decoder& BER_Decoder::decode_optional(std::optional<T>& optval, ASN1_Type type_tag, ASN1_Class class_tag) {
   BER_Object obj = get_next_object();

   if(obj.is_a(type_tag, class_tag)) {
      T out{};
      if(class_tag == ASN1_Class::ExplicitContextSpecific) {
         BER_Decoder(obj, m_limits).decode(out).verify_end();
      } else {
         this->push_back(std::move(obj));
         if constexpr(std::is_base_of_v<ASN1_Object, T>) {
            // Object types check the tag in decode_from; a re-tagging
            // implicit override of an object is not supported here
            this->decode(out);
         } else {
            this->decode(out, type_tag, class_tag);
         }
      }
      optval = std::move(out);
   } else {
      this->push_back(std::move(obj));
      optval = std::nullopt;
   }

   return (*this);
}

/**
* Decode an OPTIONAL or DEFAULT element with an IMPLICIT tagging
*/
template <typename T>
BER_Decoder& BER_Decoder::decode_optional_implicit(T& out,
                                                   ASN1_Type type_tag,
                                                   ASN1_Class class_tag,
                                                   ASN1_Type real_type,
                                                   ASN1_Class real_class,
                                                   const T& default_value) {
   BER_Object obj = get_next_object();

   if(obj.is_a(type_tag, class_tag)) {
      decode_implicit(std::move(obj), out, real_type, real_class);
   } else {
      // Not what we wanted, push it back on the stream
      out = default_value;
      push_back(std::move(obj));
   }

   return (*this);
}

/**
* Decode a list of homogeneously typed values
*/
template <typename T>
BER_Decoder& BER_Decoder::decode_list(std::vector<T>& vec, ASN1_Type type_tag, ASN1_Class class_tag) {
   BER_Decoder list = start_cons(type_tag, class_tag);

   while(list.more_items()) {
      T value;
      list.decode(value);
      vec.push_back(std::move(value));
   }

   list.end_cons();

   return (*this);
}

/**
* Decode an optional list of homogeneously typed values
*/
template <typename T>
bool BER_Decoder::decode_optional_list(std::vector<T>& vec, ASN1_Type type_tag, ASN1_Class class_tag) {
   if(peek_next_object().is_a(type_tag, class_tag)) {
      decode_list(vec, type_tag, class_tag);
      return true;
   }

   return false;
}

}  // namespace Botan

#endif
#ifndef BOTAN_BIGINT_H_
#define BOTAN_BIGINT_H_


namespace Botan {

class RandomNumberGenerator;

/**
 * Arbitrary precision integer
 */
class BOTAN_PUBLIC_API(2, 0) BigInt final {
   public:
      /**
       * Base enumerator for encoding and decoding
       */
      enum Base : uint16_t /* NOLINT(*-use-enum-class) */ {
         Decimal BOTAN_DEPRECATED("All functions using this enum are deprecated") = 10,
         Hexadecimal BOTAN_DEPRECATED("All functions using this enum are deprecated") = 16,
         Binary BOTAN_DEPRECATED("All functions using this enum are deprecated") = 256
      };

      /**
       * Sign symbol definitions for positive and negative numbers
       */
      enum Sign : uint8_t /* NOLINT(*-use-enum-class) */ { Negative = 0, Positive = 1 };

      /**
       * Create empty (zero) BigInt
       */
      BigInt() = default;

      /**
       * Create a 0-value BigInt
       */
      static BigInt zero() { return BigInt(); }

      /**
       * Create a 1-value BigInt
       */
      static BigInt one() { return BigInt::from_u64(1); }

      /**
       * Create BigInt from an unsigned 64 bit integer
       * @param n initial value of this BigInt
       */
      static BigInt from_u64(uint64_t n);

      /**
       * Create BigInt from a word (limb)
       * @param n initial value of this BigInt
       */
      //BOTAN_DEPRECATED("Use BigInt::from_u64 instead")
      static BigInt from_word(word n);

      /**
       * Create BigInt from a signed 32 bit integer
       * @param n initial value of this BigInt
       */
      BOTAN_DEPRECATED("Use BigInt::from_u64 plus negation if required instead") static BigInt from_s32(int32_t n);

      /**
       * Create BigInt from an unsigned 64 bit integer
       * @param n initial value of this BigInt
       *
       * Prefer BigInt::from_u64
       */
      BigInt(uint64_t n);  // NOLINT(*-explicit-conversions,*-explicit-constructor) TODO(Botan4) make this explicit

      /**
       * Copy Constructor
       * @param other the BigInt to copy
       */
      BigInt(const BigInt& other) = default;

      /**
       * Create BigInt from a string. If the string starts with 0x the
       * rest of the string will be interpreted as hexadecimal digits.
       * Otherwise, it will be interpreted as a decimal number.
       *
       * @param str the string to parse for an integer value
       */
      //BOTAN_DEPRECATED("Use BigInt::from_string")
      explicit BigInt(std::string_view str) { *this = BigInt::from_string(str); }

      /**
       * Create BigInt from a string.
       *
       * If the string starts with 0x the rest of the string will be
       * interpreted as hexadecimal digits. Otherwise, it will be
       * interpreted as a decimal number.
       *
       * A prefix of "-" will result in a negative integer
       *
       * @param str the string to parse for an integer value
       */
      static BigInt from_string(std::string_view str);

      /**
       * Create BigInt from a sequence of digits
       *
       * The string is interpreted as a sequence of digits in base @p radix.
       *
       * Each character must be interpretable as such a digit; there is no support
       * for whitespace or prefixes (eg '0x' or '-').
       *
       * Currently radix must be 10 or 16.
       *
       * @param digits the sequence of digits
       * @param radix the base
       */
      static BigInt from_radix_digits(std::string_view digits, size_t radix);

      /**
       * Create a BigInt from an integer in a byte array
       * @param buf the byte array holding the value
       * @param length size of buf
       */
      BigInt(const uint8_t buf[], size_t length) { assign_from_bytes(std::span{buf, length}); }

      /**
       * Create a BigInt from an integer in a byte array
       * @param bytes the byte vector holding the value
       */
      explicit BigInt(std::span<const uint8_t> bytes) { assign_from_bytes(bytes); }

      /**
       * Create a BigInt from an integer in a byte array
       * @param buf the byte array holding the value
       * @param length size of buf
       * @param base is the number base of the integer in buf
       */
      BOTAN_DEPRECATED("For hex/decimal use from_string") BigInt(const uint8_t buf[], size_t length, Base base);

      /**
       * Create a BigInt from an integer in a byte array
       *
       * Note this function is primarily used for implementing signature
       * schemes and is not useful in typical applications.
       *
       * @param buf the byte array holding the value
       * @param length size of buf
       * @param max_bits if the resulting integer is more than max_bits,
       *        it will be shifted so it is at most max_bits in length.
       */
      BOTAN_DEPRECATED("Deprecated no replacement")
      static BigInt from_bytes_with_max_bits(const uint8_t buf[], size_t length, size_t max_bits);

      /**
       * @brief Create a random BigInt of the specified size
       *
       * @param rng random number generator
       * @param bits size in bits
       * @param set_high_bit if true, the highest bit is always set
       *
       * @see randomize
       */
      BigInt(RandomNumberGenerator& rng, size_t bits, bool set_high_bit = true);

      /**
       * Create BigInt of specified size, all zeros
       * @param n size of the internal register in words
       */
      BOTAN_DEPRECATED("Deprecated no replacement") static BigInt with_capacity(size_t n);

      /**
       * Move constructor
       */
      BigInt(BigInt&& other) noexcept { this->swap(other); }

      ~BigInt() { _const_time_unpoison(); }

      /**
       * Move assignment
       */
      BigInt& operator=(BigInt&& other) noexcept {
         if(this != &other) {
            this->swap(other);
         }

         return (*this);
      }

      /**
       * Copy assignment
       */
      BigInt& operator=(const BigInt&) = default;

      /**
       * Swap this value with another
       * @param other BigInt to swap values with
       */
      void swap(BigInt& other) noexcept {
         m_data.swap(other.m_data);
         std::swap(m_signedness, other.m_signedness);
      }

      friend void swap(BigInt& x, BigInt& y) noexcept { x.swap(y); }

      /**
      * Swap the internal register with the provided one, leaving the sign unchanged
      * @param reg the register to swap with
      */
      BOTAN_DEPRECATED("Deprecated no replacement") void swap_reg(secure_vector<word>& reg) {
         m_data.swap(reg);
         // sign left unchanged
      }

      /**
       * += operator
       * @param y the BigInt to add to this
       */
      BigInt& operator+=(const BigInt& y);

      /**
       * += operator
       * @param y the word to add to this
       */
      BigInt& operator+=(word y) { return add(&y, 1, Positive); }

      /**
       * -= operator
       * @param y the BigInt to subtract from this
       */
      BigInt& operator-=(const BigInt& y);

      /**
       * -= operator
       * @param y the word to subtract from this
       */
      BigInt& operator-=(word y) { return sub(&y, 1, Positive); }

      /**
       * *= operator
       * @param y the BigInt to multiply with this
       */
      BigInt& operator*=(const BigInt& y);

      /**
       * *= operator
       * @param y the word to multiply with this
       */
      BigInt& operator*=(word y);

      /**
       * /= operator
       * @param y the BigInt to divide this by
       */
      BigInt& operator/=(const BigInt& y);

      /**
       * Modulo operator
       * @param y the modulus to reduce this by
       */
      BigInt& operator%=(const BigInt& y);

      /**
       * Modulo operator
       * @param y the modulus (word) to reduce this by
       */
      word operator%=(word y);

      /**
       * Left shift operator
       * @param shift the number of bits to shift this left by
       */
      BigInt& operator<<=(size_t shift);

      /**
       * Right shift operator
       * @param shift the number of bits to shift this right by
       */
      BigInt& operator>>=(size_t shift);

      /**
       * Increment operator
       */
      BigInt& operator++() { return (*this += 1); }

      /**
       * Decrement operator
       */
      BigInt& operator--() { return (*this -= 1); }

      /**
       * Postfix increment operator
       */
      BigInt operator++(int) {
         BigInt x = (*this);
         ++(*this);
         return x;
      }

      /**
       * Postfix decrement operator
       */
      BigInt operator--(int) {
         BigInt x = (*this);
         --(*this);
         return x;
      }

      /**
       * Unary negation operator
       * @return negative this
       */
      BigInt operator-() const;

      /**
       * ! operator
       * @return true iff this is zero, otherwise false
       */
      bool operator!() const { return is_zero(); }

      //BOTAN_DEPRECATED("Just use operator+/operator-")
      /**
      * Add a signed word array to an integer
      * @param x the first addend
      * @param y the words of the second addend
      * @param y_words the number of words in y
      * @param y_sign the sign of the second addend
      * @return the sum
      */
      static BigInt add2(const BigInt& x, const word y[], size_t y_words, Sign y_sign);

      //BOTAN_DEPRECATED("Just use operator+/operator-")
      /**
      * Add a signed word array to *this
      * @param y the words of the addend
      * @param y_words the number of words in y
      * @param sign the sign of the addend
      * @return reference to *this
      */
      BigInt& add(const word y[], size_t y_words, Sign sign);

      //BOTAN_DEPRECATED("Just use operator+/operator-")
      /**
      * Subtract a signed word array from *this
      * @param y the words of the subtrahend
      * @param y_words the number of words in y
      * @param sign the sign of the subtrahend
      * @return reference to *this
      */
      BigInt& sub(const word y[], size_t y_words, Sign sign) {
         return add(y, y_words, sign == Positive ? Negative : Positive);
      }

      /**
       * Multiply this with y
       * @param y the BigInt to multiply with this
       * @param ws a temp workspace
       */
      BOTAN_DEPRECATED("Just use operator*") BigInt& mul(const BigInt& y, secure_vector<word>& ws);

      /**
       * Square value of *this
       * @param ws a temp workspace
       */
      BOTAN_DEPRECATED("Deprecated no replacement") BigInt& square(secure_vector<word>& ws);

      /**
       * Set *this to y - *this
       * @param y the BigInt to subtract from as a sequence of words
       * @param y_words length of y in words
       * @param ws a temp workspace
       */
      BOTAN_DEPRECATED("Deprecated no replacement")
      BigInt& rev_sub(const word y[], size_t y_words, secure_vector<word>& ws);

      /**
       * Set *this to (*this + y) % mod
       * This function assumes *this is >= 0 && < mod
       * @param y the BigInt to add - assumed y >= 0 and y < mod
       * @param mod the positive modulus
       * @param ws a temp workspace
       */
      BOTAN_DEPRECATED("Deprecated no replacement")
      BigInt& mod_add(const BigInt& y, const BigInt& mod, secure_vector<word>& ws);

      /**
       * Set *this to (*this - y) % mod
       * This function assumes *this is >= 0 && < mod
       * @param y the BigInt to subtract - assumed y >= 0 and y < mod
       * @param mod the positive modulus
       * @param ws a temp workspace
       */
      BOTAN_DEPRECATED("Deprecated no replacement")
      BigInt& mod_sub(const BigInt& y, const BigInt& mod, secure_vector<word>& ws);

      /**
       * Set *this to (*this * y) % mod
       * This function assumes *this is >= 0 && < mod
       * y should be small, less than 16
       * @param y the small integer to multiply by
       * @param mod the positive modulus
       * @param ws a temp workspace
       */
      BOTAN_DEPRECATED("Deprecated no replacement")
      BigInt& mod_mul(uint8_t y, const BigInt& mod, secure_vector<word>& ws);

      /**
       * Return *this % mod
       *
       * Assumes that *this is (if anything) only slightly larger than
       * mod and performs repeated subtractions. It should not be used if
       * *this is much larger than mod, instead use modulo operator.
       */
      BOTAN_DEPRECATED("Deprecated no replacement") size_t reduce_below(const BigInt& mod, secure_vector<word>& ws);

      /**
       * Return *this % mod
       *
       * Assumes that *this is (if anything) only slightly larger than mod and
       * performs repeated subtractions. It should not be used if *this is much
       * larger than mod, instead use modulo operator.
       *
       * Performs exactly bound subtractions, so if *this is >= bound*mod then the
       * result will not be fully reduced. If bound is zero, nothing happens.
       */
      BOTAN_DEPRECATED("Deprecated no replacement")
      void ct_reduce_below(const BigInt& mod, secure_vector<word>& ws, size_t bound);

      /**
       * Zeroize the BigInt. The size of the underlying register is not
       * modified.
       */
      void clear() {
         m_data.set_to_zero();
         m_signedness = Positive;
      }

      /**
       * Compare this to another BigInt
       * @param n the BigInt value to compare with
       * @param check_signs include sign in comparison?
       * @result if (this<n) return -1, if (this>n) return 1, if both
       * values are identical return 0 [like Perl's <=> operator]
       */
      int32_t cmp(const BigInt& n, bool check_signs = true) const;

      /**
       * Compare this to another BigInt
       * @param n the BigInt value to compare with
       * @result true if this == n or false otherwise
       */
      bool is_equal(const BigInt& n) const;

      /**
       * Compare this to another BigInt
       * @param n the BigInt value to compare with
       * @result true if this < n or false otherwise
       */
      bool is_less_than(const BigInt& n) const;

      /**
       * Compare this to an integer
       * @param n the value to compare with
       * @result if (this<n) return -1, if (this>n) return 1, if both
       * values are identical return 0 [like Perl's <=> operator]
       */
      int32_t cmp_word(word n) const;

      /**
       * Test if the integer has an even value
       * @result true if the integer is even, false otherwise
       */
      bool is_even() const { return !get_bit(0); }

      /**
       * Test if the integer has an odd value
       * @result true if the integer is odd, false otherwise
       */
      bool is_odd() const { return get_bit(0); }

      /**
       * Return the signum of this integer
       * @result -1 if negative, 0 if zero, 1 if positive
       */
      int signum() const {
         if(sig_words() == 0) {
            return 0;
         }
         return (sign() == Negative) ? -1 : 1;
      }

      /**
       * Test if the integer is not zero
       * @result true if the integer is non-zero, false otherwise
       */
      BOTAN_DEPRECATED("Use signum() != 0") bool is_nonzero() const { return signum() != 0; }

      /**
       * Test if the integer is zero
       * @result true if the integer is zero, false otherwise
       */
      bool is_zero() const { return sig_words() == 0; }

      /**
       * Set bit at specified position
       * @param n bit position to set
       */
      void set_bit(size_t n) { conditionally_set_bit(n, true); }

      /**
       * Conditionally set bit at specified position. Note if set_it is
       * false, nothing happens, and if the bit is already set, it
       * remains set.
       *
       * @param n bit position to set
       * @param set_it if the bit should be set
       */
      void conditionally_set_bit(size_t n, bool set_it) {
         const size_t which = n / (sizeof(word) * 8);
         const word mask = static_cast<word>(set_it) << (n % (sizeof(word) * 8));
         m_data.set_word_at(which, word_at(which) | mask);
      }

      /**
       * Clear bit at specified position
       * @param n bit position to clear
       */
      void clear_bit(size_t n);

      /**
       * Clear all but the lowest n bits
       * @param n amount of bits to keep
       */
      BOTAN_DEPRECATED("Deprecated no replacement") void mask_bits(size_t n) { m_data.mask_bits(n); }

      /**
       * Return bit value at specified position
       * @param n the bit offset to test
       * @result true, if the bit at position n is set, false otherwise
       */
      bool get_bit(size_t n) const { return ((word_at(n / (sizeof(word) * 8)) >> (n % (sizeof(word) * 8))) & 1) == 1; }

      /**
       * Return (a maximum of) 32 bits of the complete value
       * @param offset the offset to start extracting
       * @param length amount of bits to extract (starting at offset)
       * @result the integer extracted from the register starting at
       * offset with specified length
       */
      BOTAN_DEPRECATED("Deprecated no replacement") uint32_t get_substring(size_t offset, size_t length) const;

      /**
       * Convert this value into a uint32_t, if it is in the range
       * [0 ... 2**32-1], or otherwise throw an exception.
       * @result the value as a uint32_t if conversion is possible
       */
      BOTAN_DEPRECATED("Deprecated no replacement") uint32_t to_u32bit() const;

      /**
       * Convert this value to a decimal string.
       * Warning: decimal conversions are relatively slow
       *
       * If the integer is zero then "0" is returned.
       * If the integer is negative then "-" is prefixed.
       */
      std::string to_dec_string() const;

      /**
       * Convert this value to a hexadecimal string.
       *
       * If the integer is negative then "-" is prefixed.
       * Then a prefix of "0x" is added.
       * Follows is a sequence of hexadecimal characters in uppercase.
       *
       * The number of hexadecimal characters is always an even number,
       * with a zero prefix being included if necessary.
       * For example encoding the integer "5" results in "0x05"
       */
      std::string to_hex_string() const;

      /**
      * Return a byte of the big-endian encoding of this integer
       * @param n the offset to get a byte from
       * @result byte at offset n
       */
      uint8_t byte_at(size_t n) const;

      /**
       * Return the word at a specified position of the internal register
       * @param n position in the register
       * @return value at position n
       */
      word word_at(size_t n) const { return m_data.get_word_at(n); }

      /**
      * Set the word at a specified position of the internal register
      * @param i position in the register
      * @param w the value to set
      */
      BOTAN_DEPRECATED("Deprecated no replacement") void set_word_at(size_t i, word w) { m_data.set_word_at(i, w); }

      /**
      * Replace the internal register with the given words
      * @param w the words to set
      * @param len the number of words in w
      */
      BOTAN_DEPRECATED("Deprecated no replacement") void set_words(const word w[], size_t len) {
         m_data.set_words(w, len);
      }

      /**
       * Tests if the sign of the integer is negative
       * @result true, iff the integer has a negative sign
       */
      BOTAN_DEPRECATED("Use signum() < 0") bool is_negative() const { return signum() < 0; }

      /**
       * Tests if the sign of the integer is positive
       *
       * Note that this is testing the sign, thus it returns true also for zero
       * Prefer signum which is unambiguous
       *
       * @result true, iff the integer has a positive sign
       */
      BOTAN_DEPRECATED("Use signum() >= 0 or signum() > 0 as appropriate") bool is_positive() const {
         return signum() >= 0;
      }

      /**
       * Return the sign of the integer
       * @result the sign of the integer
       */
      Sign sign() const { return (m_signedness); }

      /**
      * Return the sign opposite to that of this integer
       * @result the opposite sign of the represented integer value
       */
      Sign reverse_sign() const {
         if(sign() == Positive) {
            return Negative;
         }
         return Positive;
      }

      /**
       * Flip the sign of this BigInt
       */
      BOTAN_DEPRECATED("Deprecated no replacement") void flip_sign() { set_sign(reverse_sign()); }

      /**
       * Set sign of the integer
       * @param sign new Sign to set
       */
      void set_sign(Sign sign) {
         if(sign == Negative && is_zero()) {
            sign = Positive;
         }

         m_signedness = sign;
      }

      /**
      * Return the absolute value of this integer
       * @result absolute (positive) value of this
       */
      BigInt abs() const;

      /**
       * Give size of internal register
       * @result size of internal register in words
       */
      size_t size() const { return m_data.size(); }

      /**
       * Return how many words we need to hold this value
       * @result significant words of the represented integer value
       */
      size_t sig_words() const { return m_data.sig_words(); }

      /**
       * Give byte length of the integer
       * @result byte length of the represented integer value
       */
      size_t bytes() const;

      /**
       * Get the bit length of the integer
       * @result bit length of the represented integer value
       */
      size_t bits() const;

      /**
       * Get the number of high bits unset in the top (allocated) word
       * of this integer. Returns (sizeof(word) * 8) only iff *this is
       * zero. Ignores sign.
       */
      BOTAN_DEPRECATED("Deprecated no replacement") size_t top_bits_free() const;

      /**
       * Return a mutable pointer to the register
       * @result a pointer to the start of the internal register
       */
      BOTAN_DEPRECATED("Deprecated no replacement") word* mutable_data() { return m_data.mutable_data(); }

      /**
       * Return a const pointer to the register
       * @result a pointer to the start of the internal register
       */
      BOTAN_DEPRECATED("Deprecated no replacement") const word* data() const { return m_data.const_data(); }

      /**
       * Don't use this function in application code
       */
      BOTAN_DEPRECATED("Deprecated no replacement") secure_vector<word>& get_word_vector() {
         return m_data.mutable_vector();
      }

      /**
       * Don't use this function in application code
       */
      BOTAN_DEPRECATED("Deprecated no replacement") const secure_vector<word>& get_word_vector() const {
         return m_data.const_vector();
      }

      /**
       * Increase internal register buffer to at least n words
       * @param n new size of register
       */
      BOTAN_DEPRECATED("Deprecated no replacement") void grow_to(size_t n) const { m_data.grow_to(n); }

      /**
      * Resize the internal register, adjusting the sign if the value becomes zero
      * @param s the new size of the register in words
      */
      BOTAN_DEPRECATED("Deprecated no replacement") void resize(size_t s) {
         m_data.resize(s);
         set_sign(sign());  // handle possible zero
      }

      /**
       * Fill BigInt with a random number with size of bitsize
       *
       * If \p set_high_bit is true, the highest bit will be set, which causes
       * the entropy to be \a bits-1. Otherwise the highest bit is randomly chosen
       * by the rng, causing the entropy to be \a bits.
       *
       * @param rng the random number generator to use
       * @param bitsize number of bits the created random value should have
       * @param set_high_bit if true, the highest bit is always set
       */
      void randomize(RandomNumberGenerator& rng, size_t bitsize, bool set_high_bit = true);

      /**
       * Serialize the absolute value of this BigInt as a big endian
       * encoding.
       *
       * If out is smaller than the total bytes of the BigInt then
       * an exception is thrown.
       *
       * If out is larger than the total bytes of the BigInt then the
       * necessary number of zeros are prefixed to produce the desired
       * output length
       *
       * Zero-padding the binary encoding is useful to ensure that other
       * applications correctly parse the encoded value as "positive integer",
       * as a leading 1-bit may be interpreted as a sign bit. It also is
       * necessary when using a fixed size encoding for the integers.
       *
       * @param out destination byte span for the integer value
       */
      void serialize_to(std::span<uint8_t> out) const;

      /**
       * Serialize the value of this BigInt as a big endian encoding,
       * always returning the specified number of bytes.
       *
       * Throws if the BigInt is too large to encode in the length
       * specified.
       */
      template <typename T = std::vector<uint8_t>>
      T serialize(size_t len) const {
         // TODO this supports std::vector and secure_vector
         // it would be nice if this also could work with std::array as in
         //   bn.serialize_to<std::array<uint8_t, 32>>(32);
         T out(len);
         this->serialize_to(out);
         return out;
      }

      /**
       * Serialize the value of this BigInt as a big endian encoding.
       */
      template <typename T = std::vector<uint8_t>>
      T serialize() const {
         return serialize<T>(this->bytes());
      }

      /**
       * Store BigInt-value in a given byte array
       * @param buf destination byte array for the integer value
       */
      BOTAN_DEPRECATED("Use BigInt::serialize_to") void binary_encode(uint8_t buf[]) const {
         this->serialize_to(std::span{buf, this->bytes()});
      }

      /**
       * Store BigInt-value in a given byte array. If len is less than
       * the size of the value, then it will be truncated. If len is
       * greater than the size of the value, it will be zero-padded.
       * If len exactly equals this->bytes(), this function behaves identically
       * to binary_encode.
       *
       * Zero-padding the binary encoding is useful to ensure that other
       * applications correctly parse the encoded value as "positive integer",
       * as a leading 1-bit may be interpreted as a sign bit.
       *
       * @param buf destination byte array for the integer value
       * @param len how many bytes to write
       */
      BOTAN_DEPRECATED("Use BigInt::serialize_to") void binary_encode(uint8_t buf[], size_t len) const;

      /**
       * Read integer value from a byte array with given size
       * @param buf byte array buffer containing the integer
       * @param length size of buf
       */
      BOTAN_DEPRECATED("Use BigInt::from_bytes") void binary_decode(const uint8_t buf[], size_t length) {
         this->assign_from_bytes(std::span{buf, length});
      }

      /**
       * Read integer value from a byte vector
       * @param buf the vector to load from
       */
      BOTAN_DEPRECATED("Use BigInt::from_bytes") void binary_decode(std::span<const uint8_t> buf) {
         this->assign_from_bytes(buf);
      }

      /**
       * Place the value into out, zero-padding up to size words
       * Throw if *this cannot be represented in size words
       */
      BOTAN_DEPRECATED("Deprecated no replacement") void encode_words(word out[], size_t size) const;

      /**
       * If predicate is true assign other to *this
       * Uses a masked operation to avoid side channels
       */
      BOTAN_DEPRECATED("Deprecated no replacement") void ct_cond_assign(bool predicate, const BigInt& other);

      /**
       * If predicate is true swap *this and other
       * Uses a masked operation to avoid side channels
       */
      BOTAN_DEPRECATED("Deprecated no replacement") void ct_cond_swap(bool predicate, BigInt& other);

      /**
       * If predicate is true add value to *this
       */
      BOTAN_DEPRECATED("Deprecated no replacement") void ct_cond_add(bool predicate, const BigInt& value);

      /**
       * Shift @p shift bits to the left, runtime is independent of
       * the value of @p shift.
       */
      BOTAN_DEPRECATED("Deprecated no replacement") void ct_shift_left(size_t shift);

      /**
       * If predicate is true flip the sign of *this
       */
      void cond_flip_sign(bool predicate);

      /**
      * Mark this value as secret for constant time analysis tooling
      */
      BOTAN_DEPRECATED("replaced by internal API") void const_time_poison() const { _const_time_poison(); }

      /**
      * Mark this value as no longer secret for constant time analysis tooling
      */
      BOTAN_DEPRECATED("replaced by internal API") void const_time_unpoison() const { _const_time_unpoison(); }

      /**
      * Generate a random integer within a range
       * @param rng a random number generator
       * @param min the minimum value (must be non-negative)
       * @param max the maximum value (must be non-negative and > min)
       * @return random integer in [min,max)
       */
      static BigInt random_integer(RandomNumberGenerator& rng, const BigInt& min, const BigInt& max);

      /**
       * Create a power of two
       * @param n the power of two to create
       * @return bigint representing 2^n
       */
      static BigInt power_of_2(size_t n) {
         BigInt b;
         b.set_bit(n);
         return b;
      }

      /**
       * Encode the integer value from a BigInt to a std::vector of bytes
       * @param n the BigInt to use as integer source
       * @result secure_vector of bytes containing the bytes of the integer
       */
      BOTAN_DEPRECATED("Use BigInt::serialize") static std::vector<uint8_t> encode(const BigInt& n) {
         return n.serialize<std::vector<uint8_t>>(n.bytes());
      }

      /**
       * Encode the integer value from a BigInt to a secure_vector of bytes
       * @param n the BigInt to use as integer source
       * @result secure_vector of bytes containing the bytes of the integer
       */
      BOTAN_DEPRECATED("Use BigInt::serialize") static secure_vector<uint8_t> encode_locked(const BigInt& n) {
         return n.serialize<secure_vector<uint8_t>>(n.bytes());
      }

      /**
       * Create a BigInt from an integer in a byte array
       * @param bytes the binary value to load
       * @result BigInt representing the integer in the byte array
       */
      static BigInt from_bytes(std::span<const uint8_t> bytes);

      /**
       * Create a BigInt from an integer in a byte array
       * @param buf the binary value to load
       * @param length size of buf
       * @result BigInt representing the integer in the byte array
       */
      BOTAN_DEPRECATED("Use BigInt::from_bytes") static BigInt decode(const uint8_t buf[], size_t length) {
         return BigInt::from_bytes(std::span{buf, length});
      }

      /**
       * Create a BigInt from an integer in a byte array
       * @param buf the binary value to load
       * @result BigInt representing the integer in the byte array
       */
      BOTAN_DEPRECATED("Use BigInt::from_bytes") static BigInt decode(std::span<const uint8_t> buf) {
         return BigInt::from_bytes(buf);
      }

      /**
       * Create a BigInt from an integer in a byte array
       * @param buf the binary value to load
       * @param length size of buf
       * @param base number-base of the integer in buf
       * @result BigInt representing the integer in the byte array
       */
      BOTAN_DEPRECATED("For decimal/hex use from_string")
      static BigInt decode(const uint8_t buf[], size_t length, Base base);

      /**
       * Create a BigInt from an integer in a byte array
       * @param buf the binary value to load
       * @param base number-base of the integer in buf
       * @result BigInt representing the integer in the byte array
       */
      BOTAN_DEPRECATED("For decimal/hex use from_string") static BigInt decode(std::span<const uint8_t> buf, Base base);

      /**
       * Encode a BigInt to a byte array according to IEEE 1363
       * @param n the BigInt to encode
       * @param bytes the length of the resulting secure_vector<uint8_t>
       * @result a secure_vector<uint8_t> containing the encoded BigInt
       */
      BOTAN_DEPRECATED("Use BigInt::serialize")
      static secure_vector<uint8_t> encode_1363(const BigInt& n, size_t bytes) {
         return n.serialize<secure_vector<uint8_t>>(bytes);
      }

      /**
      * Encode an integer as a fixed length big-endian string per IEEE 1363
      * @param out the buffer to write to; its size determines the encoding length
      * @param n the integer to encode
      */
      BOTAN_DEPRECATED("Use BigInt::serialize_to") static void encode_1363(std::span<uint8_t> out, const BigInt& n) {
         n.serialize_to(out);
      }

      /**
      * Encode an integer as a fixed length big-endian string per IEEE 1363
      * @param out the buffer to write to
      * @param bytes the length of the encoding
      * @param n the integer to encode
      */
      BOTAN_DEPRECATED("Use BigInt::serialize_to")
      static void encode_1363(uint8_t out[], size_t bytes, const BigInt& n) {
         n.serialize_to(std::span{out, bytes});
      }

      /**
       * Encode two BigInt to a byte array according to IEEE 1363
       * @param n1 the first BigInt to encode
       * @param n2 the second BigInt to encode
       * @param bytes the length of the encoding of each single BigInt
       * @result a secure_vector<uint8_t> containing the concatenation of the two encoded BigInt
       */
      BOTAN_DEPRECATED("Deprecated no replacement")
      static secure_vector<uint8_t> encode_fixed_length_int_pair(const BigInt& n1, const BigInt& n2, size_t bytes);

      /**
       * Return a span over the register
       *
       * @warning this is an implementation detail which is not for
       * public use and not covered by SemVer.
       *
       * @result span over the internal register
       */
      std::span<const word> _as_span() const { return m_data.const_span(); }

      /**
       * Return a const pointer to the register
       *
       * @warning this is an implementation detail which is not for
       * public use and not covered by SemVer.
       *
       * @result a pointer to the start of the internal register
       */
      const word* _data() const { return m_data.const_data(); }

      /**
       * Read integer value from a byte vector (big endian)
       *
       * @warning this is an implementation detail which is not for
       * public use and not covered by SemVer. In applications use
       * BigInt::from_bytes
       *
       * @param bytes the span of bytes to load
       */
      void _assign_from_bytes(std::span<const uint8_t> bytes) { assign_from_bytes(bytes); }

      /**
       * Create a BigInt from a word vector
       *
       * @warning this is an implementation detail which is not for
       * public use and not covered by SemVer.
       */
      static BigInt _from_words(secure_vector<word>& words) {
         BigInt bn;
         bn.m_data.swap(words);
         return bn;
      }

      /**
       * Mark this BigInt as holding secret data
       *
       * @warning this is an implementation detail which is not for
       * public use and not covered by SemVer.
       */
      void _const_time_poison() const;

      /**
       * Mark this BigInt as no longer holding secret data
       *
       * @warning this is an implementation detail which is not for
       * public use and not covered by SemVer.
       */
      void _const_time_unpoison() const;

   private:
      /**
       * Read integer value from a byte vector (big endian)
       * @param bytes the span of bytes to load
       */
      void assign_from_bytes(std::span<const uint8_t> bytes);

      class Data final {
         public:
            word* mutable_data() {
               invalidate_sig_words();
               return m_reg.data();
            }

            const word* const_data() const { return m_reg.data(); }

            std::span<const word> const_span() const { return std::span{m_reg}; }

            secure_vector<word>& mutable_vector() {
               invalidate_sig_words();
               return m_reg;
            }

            const secure_vector<word>& const_vector() const { return m_reg; }

            word get_word_at(size_t n) const {
               if(n < m_reg.size()) {
                  return m_reg[n];
               }
               return 0;
            }

            void set_word_at(size_t i, word w) {
               invalidate_sig_words();
               if(i >= m_reg.size()) {
                  grow_to(i + 1);
               }
               m_reg[i] = w;
            }

            void set_words(const word w[], size_t len) {
               invalidate_sig_words();
               m_reg.assign(w, w + len);
            }

            void set_to_zero();

            void mask_bits(size_t n);

            void grow_to(size_t n) const {
               if(n > size()) {
                  if(n <= m_reg.capacity()) {
                     m_reg.resize(n);
                  } else {
                     m_reg.resize(n + (8 - (n % 8)));
                  }
               }
            }

            size_t size() const { return m_reg.size(); }

            void shrink_to_fit(size_t min_size = 0) {
               const size_t words = std::max(min_size, sig_words());
               m_reg.resize(words);
            }

            void resize(size_t s) {
               const bool shrinking = s < m_reg.size();
               m_reg.resize(s);
               if(shrinking) {
                  invalidate_sig_words();
               }
            }

            void swap(Data& other) noexcept {
               m_reg.swap(other.m_reg);
               std::swap(m_sig_words, other.m_sig_words);
            }

            void swap(secure_vector<word>& reg) noexcept {
               m_reg.swap(reg);
               invalidate_sig_words();
            }

            void invalidate_sig_words() const noexcept { m_sig_words = sig_words_npos; }

            size_t sig_words() const {
               if(m_sig_words == sig_words_npos) {
                  m_sig_words = calc_sig_words();
               }
               return m_sig_words;
            }

         private:
            static const size_t sig_words_npos = static_cast<size_t>(-1);

            size_t calc_sig_words() const;

            mutable secure_vector<word> m_reg;
            mutable size_t m_sig_words = sig_words_npos;
      };

      Data m_data;
      Sign m_signedness = Positive;
};

/**
* Add two integers
* @param x the first addend
* @param y the second addend
* @return (x + y)
*/
inline BigInt operator+(const BigInt& x, const BigInt& y) {
   return BigInt::add2(x, y._data(), y.sig_words(), y.sign());
}

/**
* Add a word to an integer
* @param x the first addend
* @param y the second addend
* @return (x + y)
*/
inline BigInt operator+(const BigInt& x, word y) {
   return BigInt::add2(x, &y, 1, BigInt::Positive);
}

/**
* Add an integer to a word
* @param x the first addend
* @param y the second addend
* @return (x + y)
*/
inline BigInt operator+(word x, const BigInt& y) {
   return y + x;
}

/**
* Subtract two integers
* @param x the minuend
* @param y the subtrahend
* @return (x - y)
*/
inline BigInt operator-(const BigInt& x, const BigInt& y) {
   return BigInt::add2(x, y._data(), y.sig_words(), y.reverse_sign());
}

/**
* Subtract a word from an integer
* @param x the minuend
* @param y the subtrahend
* @return (x - y)
*/
inline BigInt operator-(const BigInt& x, word y) {
   return BigInt::add2(x, &y, 1, BigInt::Negative);
}

/**
* Multiply two integers
* @param x the first factor
* @param y the second factor
* @return (x * y)
*/
BOTAN_PUBLIC_API(2, 0) BigInt operator*(const BigInt& x, const BigInt& y);

/**
* Multiply an integer by a word
* @param x the first factor
* @param y the second factor
* @return (x * y)
*/
BOTAN_PUBLIC_API(2, 8) BigInt operator*(const BigInt& x, word y);

/**
* Multiply a word by an integer
* @param x the first factor
* @param y the second factor
* @return (x * y)
*/
inline BigInt operator*(word x, const BigInt& y) {
   return y * x;
}

/**
* Divide two integers
* @param x the dividend
* @param d the divisor
* @return (x / d), rounded towards zero
*/
BOTAN_PUBLIC_API(2, 0) BigInt operator/(const BigInt& x, const BigInt& d);

/**
* Divide an integer by a word
* @param x the dividend
* @param m the divisor
* @return (x / m), rounded towards zero
*/
BOTAN_PUBLIC_API(2, 0) BigInt operator/(const BigInt& x, word m);

/**
* Reduce an integer modulo another
* @param x the value to reduce
* @param m the modulus
* @return (x % m)
*/
BOTAN_PUBLIC_API(2, 0) BigInt operator%(const BigInt& x, const BigInt& m);

/**
* Reduce an integer modulo a word
* @param x the value to reduce
* @param m the modulus
* @return (x % m)
*/
BOTAN_PUBLIC_API(2, 0) word operator%(const BigInt& x, word m);

/**
* Shift an integer left
* @param x the value to shift
* @param n the number of bits to shift by
* @return (x << n)
*/
BOTAN_PUBLIC_API(2, 0) BigInt operator<<(const BigInt& x, size_t n);

/**
* Shift an integer right
* @param x the value to shift
* @param n the number of bits to shift by
* @return (x >> n)
*/
BOTAN_PUBLIC_API(2, 0) BigInt operator>>(const BigInt& x, size_t n);

/**
* Compare two integers
* @param a the first operand
* @param b the second operand
* @return true if a is equal to b
*/
inline bool operator==(const BigInt& a, const BigInt& b) {
   return a.is_equal(b);
}

/**
* Compare two integers
* @param a the first operand
* @param b the second operand
* @return true if a is not equal to b
*/
inline bool operator!=(const BigInt& a, const BigInt& b) {
   return !a.is_equal(b);
}

/**
* Compare two integers
* @param a the first operand
* @param b the second operand
* @return true if a is less than or equal to b
*/
inline bool operator<=(const BigInt& a, const BigInt& b) {
   return (a.cmp(b) <= 0);
}

/**
* Compare two integers
* @param a the first operand
* @param b the second operand
* @return true if a is greater than or equal to b
*/
inline bool operator>=(const BigInt& a, const BigInt& b) {
   return (a.cmp(b) >= 0);
}

/**
* Compare two integers
* @param a the first operand
* @param b the second operand
* @return true if a is less than b
*/
inline bool operator<(const BigInt& a, const BigInt& b) {
   return a.is_less_than(b);
}

/**
* Compare two integers
* @param a the first operand
* @param b the second operand
* @return true if a is greater than b
*/
inline bool operator>(const BigInt& a, const BigInt& b) {
   return b.is_less_than(a);
}

/**
* Compare an integer with a word
* @param a the first operand
* @param b the second operand
* @return true if a is equal to b
*/
inline bool operator==(const BigInt& a, word b) {
   return (a.cmp_word(b) == 0);
}

/**
* Compare an integer with a word
* @param a the first operand
* @param b the second operand
* @return true if a is not equal to b
*/
inline bool operator!=(const BigInt& a, word b) {
   return (a.cmp_word(b) != 0);
}

/**
* Compare an integer with a word
* @param a the first operand
* @param b the second operand
* @return true if a is less than or equal to b
*/
inline bool operator<=(const BigInt& a, word b) {
   return (a.cmp_word(b) <= 0);
}

/**
* Compare an integer with a word
* @param a the first operand
* @param b the second operand
* @return true if a is greater than or equal to b
*/
inline bool operator>=(const BigInt& a, word b) {
   return (a.cmp_word(b) >= 0);
}

/**
* Compare an integer with a word
* @param a the first operand
* @param b the second operand
* @return true if a is less than b
*/
inline bool operator<(const BigInt& a, word b) {
   return (a.cmp_word(b) < 0);
}

/**
* Compare an integer with a word
* @param a the first operand
* @param b the second operand
* @return true if a is greater than b
*/
inline bool operator>(const BigInt& a, word b) {
   return (a.cmp_word(b) > 0);
}

/**
* Write an integer to an output stream
* @param stream the stream to write to
* @param n the integer to write
* @return reference to the stream
*/
BOTAN_DEPRECATED("Use BigInt::to_{hex,dec}_string")
BOTAN_PUBLIC_API(2, 0) std::ostream& operator<<(std::ostream& stream, const BigInt& n);

/**
* Read an integer from an input stream
* @param stream the stream to read from
* @param n set to the integer which was read
* @return reference to the stream
*/
BOTAN_DEPRECATED("Use BigInt::from_string")
BOTAN_PUBLIC_API(2, 0) std::istream& operator>>(std::istream& stream, BigInt& n);

}  // namespace Botan

#endif
#ifndef BOTAN_BUFFERED_COMPUTATION_H_
#define BOTAN_BUFFERED_COMPUTATION_H_


namespace Botan {

/**
* This class represents any kind of computation which uses an internal
* state, such as hash functions or MACs
*/
class BOTAN_PUBLIC_API(2, 0) Buffered_Computation /* NOLINT(*special-member-functions) */ {
   public:
      /**
      * Return the output length of this function
      * @return length of the output of this function in bytes
      */
      virtual size_t output_length() const = 0;

      /**
      * Add new input to process.
      * @param in the input to process as a byte array
      * @param length of param in in bytes
      */
      void update(const uint8_t in[], size_t length) { add_data({in, length}); }

      /**
      * Add new input to process.
      * @param in the input to process as a contiguous data range
      */
      void update(std::span<const uint8_t> in) { add_data(in); }

      /**
      * Add new input to process, encoded as a big-endian integer
      * @param val the value to process
      */
      void update_be(uint16_t val);

      /**
      * Add new input to process, encoded as a big-endian integer
      * @param val the value to process
      */
      void update_be(uint32_t val);

      /**
      * Add new input to process, encoded as a big-endian integer
      * @param val the value to process
      */
      void update_be(uint64_t val);

      /**
      * Add new input to process, encoded as a little-endian integer
      * @param val the value to process
      */
      void update_le(uint16_t val);

      /**
      * Add new input to process, encoded as a little-endian integer
      * @param val the value to process
      */
      void update_le(uint32_t val);

      /**
      * Add new input to process, encoded as a little-endian integer
      * @param val the value to process
      */
      void update_le(uint64_t val);

      /**
      * Add new input to process.
      * @param str the input to process as a std::string_view. Will be interpreted
      * as a byte array based on the strings encoding.
      */
      void update(std::string_view str);

      /**
      * Process a single byte.
      * @param in the byte to process
      */
      void update(uint8_t in) { add_data({&in, 1}); }

      /**
      * Complete the computation and retrieve the final result.
      * @param out The byte array to be filled with the result, which
      * must be of length output_length()
      */
      void final(uint8_t out[]) { final_result({out, output_length()}); }

      /**
      * Complete the computation and retrieve the final result as a container.
      * @return a contiguous container holding the result
      */
      template <concepts::resizable_byte_buffer T = secure_vector<uint8_t>>
      T final() {
         T output(output_length());
         final_result(output);
         return output;
      }

      /**
      * Complete the computation and retrieve the final result
      * @return a std::vector holding the result
      */
      std::vector<uint8_t> final_stdvec() { return final<std::vector<uint8_t>>(); }

      /**
      * Complete the computation and retrieve the final result
      * @param out the buffer to write the result to, must be output_length() bytes
      */
      void final(std::span<uint8_t> out);

      /**
      * Complete the computation and retrieve the final result
      * @param out a container which is resized to hold the result
      */
      template <concepts::resizable_byte_buffer T>
      void final(T& out) {
         out.resize(output_length());
         final_result(out);
      }

      /**
      * Update and finalize computation. Does the same as calling update()
      * and final() consecutively.
      * @param in the input to process as a byte array
      * @param length the length of the byte array
      * @result the result of the call to final()
      */
      template <concepts::resizable_byte_buffer T = secure_vector<uint8_t>>
      T process(const uint8_t in[], size_t length) {
         update(in, length);
         return final<T>();
      }

      /**
      * Update and finalize computation. Does the same as calling update()
      * and final() consecutively.
      * @param in the input to process as a string
      * @result the result of the call to final()
      */
      template <concepts::resizable_byte_buffer T = secure_vector<uint8_t>>
      T process(std::string_view in) {
         update(in);
         return final<T>();
      }

      /**
      * Update and finalize computation. Does the same as calling update()
      * and final() consecutively.
      * @param in the input to process as a contiguous container
      * @result the result of the call to final()
      */
      template <concepts::resizable_byte_buffer T = secure_vector<uint8_t>>
      T process(std::span<const uint8_t> in) {
         update(in);
         return final<T>();
      }

      virtual ~Buffered_Computation() = default;

   private:
      /**
      * Add more data to the computation
      * @param input is an input buffer
      */
      virtual void add_data(std::span<const uint8_t> input) = 0;

      /**
      * Write the final output to out
      * @param out is an output buffer of output_length()
      */
      virtual void final_result(std::span<uint8_t> out) = 0;
};

}  // namespace Botan

#endif
#ifndef BOTAN_UTIL_COMPILER_FLAGS_H_
#define BOTAN_UTIL_COMPILER_FLAGS_H_


// NOLINTBEGIN(*-macro-usage)

BOTAN_FUTURE_INTERNAL_HEADER(compiler.h)

/*
* Define BOTAN_COMPILER_HAS_BUILTIN
*/
#if defined(__has_builtin)
   #define BOTAN_COMPILER_HAS_BUILTIN(x) __has_builtin(x)
#else
   #define BOTAN_COMPILER_HAS_BUILTIN(x) 0
#endif

/*
* Define BOTAN_COMPILER_HAS_ATTRIBUTE
*/
#if defined(__has_attribute)
   #define BOTAN_COMPILER_HAS_ATTRIBUTE(x) __has_attribute(x)
   #define BOTAN_COMPILER_ATTRIBUTE(x) __attribute__((x))
#else
   #define BOTAN_COMPILER_HAS_ATTRIBUTE(x) 0
   #define BOTAN_COMPILER_ATTRIBUTE(x) /**/
#endif

/*
* Hack for Loongarch64 GCC bug
*
* For some reason __has_attribute(target) is true, but it does not support the
* target attribute... this supposedly is fixed in GCC 15 but this is untested.
*/
#if defined(__GNUC__) && defined(__loongarch64) && (__GNUC__ <= 14)
   #define BOTAN_COMPILER_DOES_NOT_HAVE_TARGET_ATTRIBUTE
#endif

/*
* Define BOTAN_FUNC_ISA
*
* TODO(Botan4) Move this to isa_extn.h
*/
#if BOTAN_COMPILER_HAS_ATTRIBUTE(target) && !defined(BOTAN_COMPILER_DOES_NOT_HAVE_TARGET_ATTRIBUTE)
   #define BOTAN_FUNC_ISA(isa) BOTAN_COMPILER_ATTRIBUTE(target(isa))
#else
   #define BOTAN_FUNC_ISA(isa)
#endif

/*
* Define BOTAN_FUNC_ISA_INLINE
*
* TODO(Botan4) Remove this
*/
#define BOTAN_FUNC_ISA_INLINE(isa) BOTAN_FUNC_ISA(isa) BOTAN_FORCE_INLINE

/*
* Define BOTAN_EARLY_INIT
*/
#if BOTAN_COMPILER_HAS_ATTRIBUTE(init_priority)
   #define BOTAN_EARLY_INIT(prio) BOTAN_COMPILER_ATTRIBUTE(init_priority(prio))
#else
   #define BOTAN_EARLY_INIT(prio) /**/
#endif

/*
* Define BOTAN_FORCE_INLINE
*/
#if !defined(BOTAN_FORCE_INLINE)

   #if BOTAN_COMPILER_HAS_ATTRIBUTE(always_inline)
      #define BOTAN_FORCE_INLINE inline BOTAN_COMPILER_ATTRIBUTE(always_inline)

   #elif defined(_MSC_VER)
      #define BOTAN_FORCE_INLINE __forceinline

   #else
      #define BOTAN_FORCE_INLINE inline
   #endif

#endif

// NOLINTEND(*-macro-usage)

#endif
#ifndef BOTAN_DATA_SRC_H_
#define BOTAN_DATA_SRC_H_


namespace Botan {

/**
* This class represents an abstract data source object.
*/
class BOTAN_PUBLIC_API(2, 0) DataSource {
   public:
      /**
      * Read from the source. Moves the internal offset so that every
      * call to read will return a new portion of the source.
      *
      * @param out the byte array to write the result to
      * @param length the length of the byte array out
      * @return length in bytes that was actually read and put
      * into out
      */
      [[nodiscard]] virtual size_t read(uint8_t out[], size_t length) = 0;

      /**
      * Test whether at least n further bytes can be read
      * @param n the number of bytes required
      * @return true if at least n bytes remain
      */
      virtual bool check_available(size_t n) = 0;

      /**
      * Read from the source but do not modify the internal
      * offset. Consecutive calls to peek() will return portions of
      * the source starting at the same position.
      *
      * @param out the byte array to write the output to
      * @param length the length of the byte array out
      * @param peek_offset the offset into the stream to read at
      * @return length in bytes that was actually read and put
      * into out
      */
      [[nodiscard]] virtual size_t peek(uint8_t out[], size_t length, size_t peek_offset) const = 0;

      /**
      * Test whether the source still has data that can be read.
      * @return true if there is no more data to read, false otherwise
      */
      virtual bool end_of_data() const = 0;

      /**
      * return the id of this data source
      * @return std::string representing the id of this data source
      */
      virtual std::string id() const { return ""; }

      /**
      * Read one byte.
      * @param out the byte to read to
      * @return length in bytes that was actually read and put
      * into out
      */
      size_t read_byte(uint8_t& out);

      /**
      * Read one byte.
      *
      * Returns nullopt if no further bytes are available
      */
      std::optional<uint8_t> read_byte();

      /**
      * Peek at one byte.
      * @param out an output byte
      * @return length in bytes that was actually read and put
      * into out
      */
      size_t peek_byte(uint8_t& out) const;

      /**
      * Discard the next N bytes of the data
      * @param N the number of bytes to discard
      * @return number of bytes actually discarded
      */
      size_t discard_next(size_t N);

      /**
      * Count the bytes consumed from this source so far
      * @return number of bytes read so far
      */
      virtual size_t get_bytes_read() const = 0;

      /// Default constructor
      DataSource() = default;

      virtual ~DataSource() = default;

      // No copy available
      DataSource(const DataSource&) = delete;
      DataSource& operator=(const DataSource&) = delete;

      /// Move constructor
      DataSource(DataSource&&) = default;

      /// Move assignment
      /// @return reference to this
      DataSource& operator=(DataSource&&) = default;
};

/**
* This class represents a Memory-Based DataSource
*/
class BOTAN_PUBLIC_API(2, 0) DataSource_Memory final : public DataSource {
   public:
      /**
      * Read from the source, advancing the internal offset
      * @param buf the byte array to write the result to
      * @param length the length of the byte array buf
      * @return length in bytes that was actually read and put into buf
      */
      size_t read(uint8_t buf[], size_t length) override;

      /**
      * Read from the source without modifying the internal offset
      * @param buf the byte array to write the result to
      * @param length the length of the byte array buf
      * @param offset the offset into the stream to read at
      * @return length in bytes that was actually read and put into buf
      */
      size_t peek(uint8_t buf[], size_t length, size_t offset) const override;

      /**
      * Test whether at least n further bytes can be read
      * @param n the number of bytes required
      * @return true if at least n bytes remain
      */
      bool check_available(size_t n) override;

      /**
      * Test whether the source still has data that can be read
      * @return true if there is no more data to read, false otherwise
      */
      bool end_of_data() const override;

      /**
      * Construct a memory source that reads from a string
      * @param in the string to read from
      */
      explicit DataSource_Memory(std::string_view in);

      /**
      * Construct a memory source that reads from a byte array
      * @param in the byte array to read from
      * @param length the length of the byte array
      */
      DataSource_Memory(const uint8_t in[], size_t length) : DataSource_Memory(std::span<const uint8_t>(in, length)) {}

      /**
      * Construct a memory source that reads from a secure_vector
      * @param in the MemoryRegion to read from
      */
      explicit DataSource_Memory(secure_vector<uint8_t> in) : m_source(std::move(in)), m_offset(0) {}

      /**
      * Construct a memory source that reads from an arbitrary byte buffer
      * @param in the MemoryRegion to read from
      */
      explicit DataSource_Memory(std::span<const uint8_t> in) : m_offset(0) {
         // Guard against forming a range from a null pointer (eg an empty span)
         if(!in.empty()) {
            m_source.assign(in.begin(), in.end());
         }
      }

      /**
      * Construct a memory source that reads from a std::vector
      * @param in the MemoryRegion to read from
      */
      explicit DataSource_Memory(const std::vector<uint8_t>& in) : DataSource_Memory(std::span<const uint8_t>(in)) {}

      /**
      * Count the bytes consumed from this source so far
      * @return number of bytes read so far
      */
      size_t get_bytes_read() const override { return m_offset; }

   private:
      secure_vector<uint8_t> m_source;
      size_t m_offset;
};

/**
* This class represents a Stream-Based DataSource.
*/
class BOTAN_PUBLIC_API(2, 0) DataSource_Stream final : public DataSource {
   public:
      /**
      * Read from the source, advancing the internal offset
      * @param buf the byte array to write the result to
      * @param length the length of the byte array buf
      * @return length in bytes that was actually read and put into buf
      */
      size_t read(uint8_t buf[], size_t length) override;

      /**
      * Read from the source without modifying the internal offset
      * @param buf the byte array to write the result to
      * @param length the length of the byte array buf
      * @param offset the offset into the stream to read at
      * @return length in bytes that was actually read and put into buf
      */
      size_t peek(uint8_t buf[], size_t length, size_t offset) const override;

      /**
      * Test whether at least n further bytes can be read
      * @param n the number of bytes required
      * @return true if at least n bytes remain
      */
      bool check_available(size_t n) override;

      /**
      * Test whether the source still has data that can be read
      * @return true if there is no more data to read, false otherwise
      */
      bool end_of_data() const override;

      /**
      * Return the id of this data source
      * @return a string representing the id of this data source
      */
      std::string id() const override;

      /**
      * Construct a Stream-Based DataSource from an istream
      * @param in the stream to read from
      * @param id an identifier for this source, used in error messages
      */
      BOTAN_FUTURE_EXPLICIT DataSource_Stream(std::istream& in, std::string_view id = "<std::istream>");

#if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)
      /**
      * Construct a Stream-Based DataSource from filesystem path
      * @param filename the path to the file
      * @param use_binary whether to treat the file as binary or not
      */
      BOTAN_FUTURE_EXPLICIT DataSource_Stream(std::string_view filename, bool use_binary = false);
#endif

      // Stream data sources are not copyable or moveable
      DataSource_Stream(const DataSource_Stream&) = delete;
      DataSource_Stream(DataSource_Stream&&) = delete;
      DataSource_Stream& operator=(const DataSource_Stream&) = delete;
      DataSource_Stream& operator=(DataSource_Stream&&) = delete;

      ~DataSource_Stream() override;

      /**
      * Count the bytes consumed from this source so far
      * @return number of bytes read so far
      */
      size_t get_bytes_read() const override { return m_total_read; }

   private:
      const std::string m_identifier;

      std::unique_ptr<std::istream> m_source_memory;
      std::istream& m_source;
      size_t m_total_read;
};

}  // namespace Botan

#endif
#ifndef BOTAN_SQL_DATABASE_H_
#define BOTAN_SQL_DATABASE_H_


namespace Botan {

/**
* Abstract interface to a SQL database
*/
class BOTAN_PUBLIC_API(2, 0) SQL_Database /* NOLINT(*-special-member-functions) */ {
   public:
      /**
      * An error occurred while interacting with the database
      */
      class BOTAN_PUBLIC_API(2, 0) SQL_DB_Error final : public Exception {
         public:
            /**
            * Create a SQL_DB_Error
            * @param what a description of the failure
            */
            explicit SQL_DB_Error(std::string_view what) : Exception("SQL database", what), m_rc(0) {}

            /**
            * Create a SQL_DB_Error
            * @param what a description of the failure
            * @param rc the database specific result code
            */
            SQL_DB_Error(std::string_view what, int rc) : Exception("SQL database", what), m_rc(rc) {}

            /**
            * Return the error type of this exception
            * @return the error type of this exception
            */
            ErrorType error_type() const noexcept override { return ErrorType::DatabaseError; }

            /**
            * Return the database specific result code
            * @return the result code passed at construction, or 0
            */
            int error_code() const noexcept override { return m_rc; }

         private:
            int m_rc;
      };

      /**
      * A prepared SQL statement
      */
      class BOTAN_PUBLIC_API(2, 0) Statement /* NOLINT(*-special-member-functions) */ {
         public:
            /**
            * Bind a string to a statement parameter
            * @param column the 1-based index of the parameter
            * @param str the value to bind
            */
            virtual void bind(int column, std::string_view str) = 0;

            /**
            * Bind an integer to a statement parameter
            * @param column the 1-based index of the parameter
            * @param i the value to bind
            */
            virtual void bind(int column, size_t i) = 0;

            /**
            * Bind a timestamp to a statement parameter
            * @param column the 1-based index of the parameter
            * @param time the value to bind
            */
            virtual void bind(int column, std::chrono::system_clock::time_point time) = 0;

            /**
            * Bind a blob to a statement parameter
            * @param column the 1-based index of the parameter
            * @param blob the value to bind
            */
            virtual void bind(int column, const std::vector<uint8_t>& blob) = 0;

            /**
            * Bind a blob to a statement parameter
            * @param column the 1-based index of the parameter
            * @param data the value to bind
            * @param len length of data in bytes
            */
            virtual void bind(int column, const uint8_t* data, size_t len) = 0;

            /**
            * Bind SQL NULL to a statement parameter
            * @param column the 1-based index of the parameter
            */
            virtual void bind_null(int column) = 0;

            /**
            * Read a blob from the current result row
            * @param column the 0-based index of the column
            * @return the blob value, valid until the next call to step
            */
            virtual std::span<const uint8_t> get_blob(int column) = 0;

            /**
            * Read a string from the current result row
            * @param column the 0-based index of the column
            * @return the string value, or nullopt if the column value was NULL
            */
            virtual std::optional<std::string> get_str(int column) = 0;

            /**
            * Read an integer from the current result row
            * @param column the 0-based index of the column
            * @return the integer value
            */
            virtual size_t get_size_t(int column) = 0;

            /**
            * Run the statement to completion
            * @return the number of result rows which were stepped over
            */
            virtual size_t spin() = 0;

            /**
            * Advance to the next result row
            * @return true if a row is available, false once the results are exhausted
            */
            virtual bool step() = 0;

            virtual ~Statement() = default;
      };

      /**
      * Create a new statement for execution.
      * Use ?1, ?2, ?3, etc for parameters to set later with bind
      *
      * @param base_sql the SQL text of the statement
      * @return the prepared statement
      */
      virtual std::shared_ptr<Statement> new_statement(std::string_view base_sql) const = 0;

      /**
      * Prepare a "SELECT <columns> FROM <table> [WHERE <where>] [LIMIT <limit>]"
      * statement. `where` is the body of the WHERE clause (e.g.
      * "id = ?1 AND name = ?2"); pass an empty string for no WHERE clause. Use
      * ?1, ?2, ... for bound parameters. Virtual so backends can override if helpful.
      *
      * @param columns the columns to select
      * @param table the table to select from
      * @param where the body of the WHERE clause, or empty for no WHERE clause
      * @param limit the maximum number of rows, or nullopt for no limit
      * @return the prepared statement
      */
      virtual std::shared_ptr<Statement> select(std::string_view columns,
                                                std::string_view table,
                                                std::string_view where = {},
                                                std::optional<size_t> limit = std::nullopt) const;

      /**
      * Prepare an upsert (insert-or-replace) statement for the given columns of
      * the given table. The returned statement expects placeholders ?1..?N
      * bound in the order the columns were given. The list must include every
      * column of the table's primary key; backends that need the key/value
      * distinction (e.g. Postgres ON CONFLICT) derive it by introspecting the
      * schema.
      *
      * @param table the table to upsert into
      * @param columns the columns to write, in placeholder order
      * @return the prepared statement
      */
      virtual std::shared_ptr<Statement> upsert(std::string_view table,
                                                std::initializer_list<std::string_view> columns) const = 0;

      /**
      * Count the rows of a table
      * @param table_name the table to count
      * @return the number of rows in the table
      */
      virtual size_t row_count(std::string_view table_name) = 0;

      /**
      * The supported column types
      */
      enum class Column_Type : uint8_t {
         Blob,
         String,
         Integer,
      };

      /**
      * The name, type and constraints of one column of a table
      */
      class Column {
         public:
            /**
            * Declare a column
            * @param name the name of the column
            * @param type the type of the column
            */
            Column(std::string name, Column_Type type) : m_name(std::move(name)), m_type(type) {}

            /**
            * Mark this column as part of the primary key
            * @return reference to this
            */
            Column& primary_key() {
               m_primary_key = true;
               return *this;
            }

            /**
            * Mark this column as NOT NULL
            * @return reference to this
            */
            Column& not_null() {
               m_not_null = true;
               return *this;
            }

            /**
            * Mark this column as UNIQUE
            * @return reference to this
            */
            Column& unique() {
               m_unique = true;
               return *this;
            }

            /**
            * Query the column name
            * @return the name of the column
            */
            const std::string& name() const { return m_name; }

            /**
            * Query the column type
            * @return the type of the column
            */
            Column_Type type() const { return m_type; }

            /**
            * Query whether this column is part of the primary key
            * @return true if primary_key was called
            */
            bool is_primary_key() const { return m_primary_key; }

            /**
            * Query whether this column is NOT NULL
            * @return true if not_null was called
            */
            bool is_not_null() const { return m_not_null; }

            /**
            * Query whether this column is UNIQUE
            * @return true if unique was called
            */
            bool is_unique() const { return m_unique; }

         private:
            std::string m_name;
            Column_Type m_type;
            bool m_primary_key = false;
            bool m_not_null = false;
            bool m_unique = false;
      };

      /**
      * The name and columns of a table, used with create_table
      */
      class Table_Schema {
         public:
            /**
            * Declare a table
            * @param name the name of the table
            * @param columns the columns of the table
            */
            Table_Schema(std::string name, std::vector<Column> columns) :
                  m_name(std::move(name)), m_columns(std::move(columns)) {}

            /**
            * Only create the table if it does not already exist
            * @return reference to this
            */
            Table_Schema& if_not_exists() {
               m_if_not_exists = true;
               return *this;
            }

            /**
            * Query the table name
            * @return the name of the table
            */
            const std::string& name() const { return m_name; }

            /**
            * Query the columns of the table
            * @return the columns of the table
            */
            const std::vector<Column>& columns() const { return m_columns; }

            /**
            * Query whether creation is conditional
            * @return true if if_not_exists was called
            */
            bool is_if_not_exists() const { return m_if_not_exists; }

         private:
            std::string m_name;
            std::vector<Column> m_columns;
            bool m_if_not_exists = false;
      };

      /**
      * Create a table
      * @param schema the name and columns of the table to create
      */
      virtual void create_table(const Table_Schema& schema) = 0;

      /**
      * Count the rows modified by the most recently executed statement
      * @return the number of rows inserted, updated or deleted
      */
      virtual size_t rows_changed_by_last_statement() = 0;

      /**
      * Prepare and run a statement to completion
      * @param sql the SQL text to execute
      * @return the number of result rows which were stepped over
      */
      virtual size_t exec(std::string_view sql) { return new_statement(sql)->spin(); }

      /**
      * Query whether this database may be used from multiple threads
      * @return true if the implementation is threadsafe
      */
      virtual bool is_threadsafe() const { return false; }

      /**
      * Return true if the given name seems to be valid as the name for a table
      *
      * Default implementation accepts non-empty [a-zA-Z0-9_]
      *
      * @param table the name to check
      * @return true if the name is acceptable as a table name
      */
      virtual bool is_valid_table_name(std::string_view table) const;

      virtual ~SQL_Database() = default;
};

}  // namespace Botan

#endif
#ifndef BOTAN_DER_ENCODER_H_
#define BOTAN_DER_ENCODER_H_


namespace Botan {

class BigInt;

/**
* General DER Encoding Object
*/
class BOTAN_PUBLIC_API(2, 0) DER_Encoder final {
   public:
      /**
      * Callback type invoked with each chunk of encoded output
      */
      typedef std::function<void(const uint8_t[], size_t)> append_fn;

      /**
      * DER encode, writing to an internal buffer
      * Use get_contents or get_contents_unlocked to read the results
      * after all encoding is completed.
      */
      DER_Encoder() = default;

      /**
      * DER encode, writing to @param vec
      * If this constructor is used, get_contents* may not be called.
      */
      BOTAN_FUTURE_EXPLICIT DER_Encoder(secure_vector<uint8_t>& vec);

      /**
      * DER encode, writing to @param vec
      * If this constructor is used, get_contents* may not be called.
      */
      BOTAN_FUTURE_EXPLICIT DER_Encoder(std::vector<uint8_t>& vec);

      /**
      * DER encode, calling append to write output
      * If this constructor is used, get_contents* may not be called.
      */
      BOTAN_FUTURE_EXPLICIT DER_Encoder(append_fn append) : m_append_output(std::move(append)) {}

      /**
      * Return the encoded contents
      *
      * Throws Invalid_State if any constructed encoding is still open, or if
      * this encoder was constructed with an output vector or append function.
      */
      secure_vector<uint8_t> get_contents();

      /**
      * Return the encoded contents as a std::vector
      *
      * If using this function, instead pass a std::vector to the
      * constructor of DER_Encoder where the output will be placed. This
      * avoids several unnecessary copies.
      */
      BOTAN_DEPRECATED("Use DER_Encoder(vector) instead") std::vector<uint8_t> get_contents_unlocked();

      /**
      * Start a constructed encoding with the given tagging. Must be closed with
      * end_cons(). Contents are emitted in the order they are encoded.
      *
      * @param type_tag the type tag of the constructed encoding
      * @param class_tag the class tag of the constructed encoding
      */
      DER_Encoder& start_cons(ASN1_Type type_tag, ASN1_Class class_tag);

      /**
      * Start a SEQUENCE. Must be closed with end_cons().
      */
      DER_Encoder& start_sequence() { return start_cons(ASN1_Type::Sequence, ASN1_Class::Universal); }

      /**
      * Start a SET/SET OF. Must be closed with end_cons(). Contents are DER sorted.
      */
      DER_Encoder& start_set() { return start_cons(ASN1_Type::Set, ASN1_Class::Universal); }

      /**
       * Start a SET/SET OF with an alternate tag. Contents are still DER sorted.
       *
       * @param type_tag the type tag of the constructed encoding
       * @param class_tag the class tag of the constructed encoding
       */
      DER_Encoder& start_set(ASN1_Type type_tag, ASN1_Class class_tag);

      /**
      * Start a SET/SET OF with a context specific tag. Contents are still DER sorted.
      *
      * @param tag the context specific tag number
      */
      DER_Encoder& start_set(uint32_t tag) { return start_set(ASN1_Type(tag), ASN1_Class::ContextSpecific); }

      /**
      * Start an IMPLICIT context specific constructed encoding
      *
      * @param tag the context specific tag number
      */
      DER_Encoder& start_context_specific(uint32_t tag) {
         return start_cons(ASN1_Type(tag), ASN1_Class::ContextSpecific);
      }

      /**
      * Start an EXPLICIT context specific constructed encoding
      *
      * @param tag the context specific tag number
      */
      DER_Encoder& start_explicit_context_specific(uint32_t tag) {
         return start_cons(ASN1_Type(tag), ASN1_Class::ExplicitContextSpecific);
      }

      /**
      * Finish the innermost open constructed encoding
      *
      * Throws Invalid_State if no constructed encoding is open.
      */
      DER_Encoder& end_cons();

      /**
      * Start a context specific constructed encoding, an alias for
      * start_context_specific()
      *
      * @param type_tag the context specific tag number
      */
      DER_Encoder& start_explicit(uint16_t type_tag);

      /**
      * Finish the innermost open constructed encoding, an alias for end_cons()
      */
      DER_Encoder& end_explicit();

      /**
      * Insert raw bytes directly into the output stream
      */
      DER_Encoder& raw_bytes(const uint8_t val[], size_t len);

      /**
      * Insert raw bytes directly into the output stream
      */
      DER_Encoder& raw_bytes(std::span<const uint8_t> val) { return raw_bytes(val.data(), val.size()); }

      /**
      * Encode a NULL
      */
      DER_Encoder& encode_null();

      /**
      * Encode a BOOLEAN
      */
      DER_Encoder& encode(bool b);

      /**
      * Encode an INTEGER
      */
      DER_Encoder& encode(size_t s);

      /**
      * Encode an INTEGER
      */
      DER_Encoder& encode(const BigInt& n);

      /**
      * Encode an OCTET STRING or an octet aligned BIT STRING
      *
      * @param val the contents of the object
      * @param real_type either ASN1_Type::OctetString or ASN1_Type::BitString
      */
      DER_Encoder& encode(std::span<const uint8_t> val, ASN1_Type real_type);

      /**
       * Encode a BIT STRING, with `bits` not including the initial unused-bits octet.
       */
      DER_Encoder& encode_bitstring(std::span<const uint8_t> bits,
                                    size_t unused_bits = 0,
                                    ASN1_Type type_tag = ASN1_Type::BitString,
                                    ASN1_Class class_tag = ASN1_Class::Universal);

      /**
      * Encode a BIT STRING
      *
      * @param bits the value to encode
      * @param type_tag the type tag to encode with
      * @param class_tag the class tag to encode with
      */
      DER_Encoder& encode_bitstring(const ASN1_BitString& bits,
                                    ASN1_Type type_tag = ASN1_Type::BitString,
                                    ASN1_Class class_tag = ASN1_Class::Universal);

      /**
      * Encode a BIT STRING with no unused bits
      *
      * @param bytes the bits to encode
      * @param type_tag the type tag to encode with
      * @param class_tag the class tag to encode with
      */
      DER_Encoder& encode_octet_aligned_bitstring(std::span<const uint8_t> bytes,
                                                  ASN1_Type type_tag = ASN1_Type::BitString,
                                                  ASN1_Class class_tag = ASN1_Class::Universal) {
         return encode_bitstring(bytes, 0, type_tag, class_tag);
      }

      /**
      * Helper for encoding BIT STRING elements that are actually bit sets, rather
      * than being OCTET STRINGS with the wrong type.
      */
      DER_Encoder& encode_named_bitstring(uint64_t bits,
                                          size_t width,
                                          ASN1_Type type_tag = ASN1_Type::BitString,
                                          ASN1_Class class_tag = ASN1_Class::Universal);

      /**
      * Encode an OCTET STRING or an octet aligned BIT STRING
      *
      * @param val the contents of the object
      * @param len the length of val in bytes
      * @param real_type either ASN1_Type::OctetString or ASN1_Type::BitString
      */
      DER_Encoder& encode(const uint8_t val[], size_t len, ASN1_Type real_type) {
         return this->encode(std::span{val, len}, real_type);
      }

      /**
      * Encode a BOOLEAN with an IMPLICIT tagging
      *
      * @param b the value to encode
      * @param type_tag the type tag to encode with
      * @param class_tag the class tag to encode with
      */
      DER_Encoder& encode(bool b, ASN1_Type type_tag, ASN1_Class class_tag = ASN1_Class::ContextSpecific);

      /**
      * Encode an INTEGER with an IMPLICIT tagging
      *
      * @param s the value to encode
      * @param type_tag the type tag to encode with
      * @param class_tag the class tag to encode with
      */
      DER_Encoder& encode(size_t s, ASN1_Type type_tag, ASN1_Class class_tag = ASN1_Class::ContextSpecific);

      /**
      * Encode an INTEGER with an IMPLICIT tagging
      *
      * @param n the value to encode
      * @param type_tag the type tag to encode with
      * @param class_tag the class tag to encode with
      */
      DER_Encoder& encode(const BigInt& n, ASN1_Type type_tag, ASN1_Class class_tag = ASN1_Class::ContextSpecific);

      /**
      * Encode an OCTET STRING or octet aligned BIT STRING with an IMPLICIT tagging
      *
      * @param value the contents of the object
      * @param real_type either ASN1_Type::OctetString or ASN1_Type::BitString
      * @param type_tag the type tag to encode with
      * @param class_tag the class tag to encode with
      */
      DER_Encoder& encode(std::span<const uint8_t> value,
                          ASN1_Type real_type,
                          ASN1_Type type_tag,
                          ASN1_Class class_tag = ASN1_Class::ContextSpecific);

      /**
      * Encode an OCTET STRING or octet aligned BIT STRING with an IMPLICIT tagging
      *
      * @param v the contents of the object
      * @param len the length of v in bytes
      * @param real_type either ASN1_Type::OctetString or ASN1_Type::BitString
      * @param type_tag the type tag to encode with
      * @param class_tag the class tag to encode with
      */
      DER_Encoder& encode(const uint8_t v[],
                          size_t len,
                          ASN1_Type real_type,
                          ASN1_Type type_tag,
                          ASN1_Class class_tag = ASN1_Class::ContextSpecific) {
         return encode(std::span{v, len}, real_type, type_tag, class_tag);
      }

      /**
      * Encode a value unless it is equal to the DEFAULT
      *
      * @param value the value to encode
      * @param default_value the value which should be omitted
      */
      template <typename T>
      BOTAN_DEPRECATED("Use the version that takes a std::optional")
      DER_Encoder& encode_optional(const T& value, const T& default_value) {
         if(value != default_value) {
            encode(value);
         }
         return (*this);
      }

      /**
      * Encode a value if it is set, otherwise write nothing
      *
      * @param value the value to encode
      */
      template <typename T>
      DER_Encoder& encode_optional(const std::optional<T>& value) {
         if(value) {
            encode(*value);
         }
         return (*this);
      }

      /**
      * Encode each element of the vector in turn
      *
      * @param values the values to encode
      */
      template <typename T>
      DER_Encoder& encode_list(const std::vector<T>& values) {
         for(size_t i = 0; i != values.size(); ++i) {
            encode(values[i]);
         }
         return (*this);
      }

      /**
      * Request for an object to encode itself to this stream
      *
      * @param obj the object to encode
      */
      DER_Encoder& encode(const ASN1_Object& obj);

      /**
      * Write the contents of another encoder to this stream if pred is true
      *
      * @param pred if false nothing is written
      * @param enc the encoder whose contents are written
      */
      DER_Encoder& encode_if(bool pred, DER_Encoder& enc) {
         if(pred) {
            return raw_bytes(enc.get_contents());
         }
         return (*this);
      }

      /**
      * Encode an object if pred is true
      *
      * @param pred if false nothing is written
      * @param obj the object to encode
      */
      DER_Encoder& encode_if(bool pred, const ASN1_Object& obj) {
         if(pred) {
            encode(obj);
         }
         return (*this);
      }

      /**
      * Encode an INTEGER if pred is true
      *
      * @param pred if false nothing is written
      * @param num the value to encode
      */
      DER_Encoder& encode_if(bool pred, size_t num) {
         if(pred) {
            encode(num);
         }
         return (*this);
      }

      /**
      * Encode a BOOLEAN if pred is true
      *
      * @param pred if false nothing is written
      * @param num the value to encode
      */
      DER_Encoder& encode_if(bool pred, bool num) {
         if(pred) {
            encode(num);
         }
         return (*this);
      }

      /**
      * Write a tag and length header followed by the given contents
      *
      * @param type_tag the type tag to encode with
      * @param class_tag the class tag to encode with
      * @param rep the contents of the object
      * @param length the length of rep in bytes
      */
      DER_Encoder& add_object(ASN1_Type type_tag, ASN1_Class class_tag, const uint8_t rep[], size_t length);

      /**
      * Write a tag and length header followed by the given contents
      *
      * @param type_tag the type tag to encode with
      * @param class_tag the class tag to encode with
      * @param rep the contents of the object
      */
      DER_Encoder& add_object(ASN1_Type type_tag, ASN1_Class class_tag, std::span<const uint8_t> rep) {
         return add_object(type_tag, class_tag, rep.data(), rep.size());
      }

      /**
      * Write a tag and length header followed by the given contents
      *
      * @param type_tag the type tag to encode with
      * @param class_tag the class tag to encode with
      * @param rep the contents of the object
      */
      DER_Encoder& add_object(ASN1_Type type_tag, ASN1_Class class_tag, const std::vector<uint8_t>& rep) {
         return add_object(type_tag, class_tag, std::span{rep});
      }

      /**
      * Write a tag and length header followed by the given contents
      *
      * @param type_tag the type tag to encode with
      * @param class_tag the class tag to encode with
      * @param rep the contents of the object
      */
      DER_Encoder& add_object(ASN1_Type type_tag, ASN1_Class class_tag, const secure_vector<uint8_t>& rep) {
         return add_object(type_tag, class_tag, std::span{rep});
      }

      /**
      * Write a tag and length header followed by the given contents
      *
      * @param type_tag the type tag to encode with
      * @param class_tag the class tag to encode with
      * @param str the contents of the object
      */
      DER_Encoder& add_object(ASN1_Type type_tag, ASN1_Class class_tag, std::string_view str);

      /**
      * Write a tag and length header followed by a single byte of contents
      *
      * @param type_tag the type tag to encode with
      * @param class_tag the class tag to encode with
      * @param val the contents of the object
      */
      DER_Encoder& add_object(ASN1_Type type_tag, ASN1_Class class_tag, uint8_t val);

      /**
       * Encode `value` and emit just its body bytes under an IMPLICIT
       * `type_tag`/`class_tag` (e.g. for `[N] IMPLICIT OBJECT IDENTIFIER` where the
       * body is an OID's arc bytes but the tag must be `[N]`). The
       * primitive/constructed bit is copied from `value`.
       */
      template <typename T>
      DER_Encoder& encode_implicit(const T& value,
                                   ASN1_Type type_tag,
                                   ASN1_Class class_tag = ASN1_Class::ContextSpecific) {
         std::vector<uint8_t> tlv;
         DER_Encoder(tlv).encode(value);
         return add_object_tlv(type_tag, class_tag, std::move(tlv));
      }

   private:
      DER_Encoder& add_object_tlv(ASN1_Type type_tag, ASN1_Class class_tag, std::vector<uint8_t> tlv);

      DER_Encoder& start_cons(ASN1_Type type_tag, ASN1_Class class_tag, bool sort_contents);

      class DER_Sequence final {
         public:
            uint32_t tag_of() const;

            void push_contents(DER_Encoder& der);

            void add_bytes(const uint8_t val[], size_t len);

            void add_bytes(const uint8_t hdr[], size_t hdr_len, const uint8_t val[], size_t val_len);

            DER_Sequence(ASN1_Type type_tag, ASN1_Class class_tag, bool sort_contents);

            DER_Sequence(DER_Sequence&& seq) noexcept :
                  m_type_tag(seq.m_type_tag),
                  m_class_tag(seq.m_class_tag),
                  m_sort_contents(seq.m_sort_contents),
                  m_contents(std::move(seq.m_contents)),
                  m_set_contents(std::move(seq.m_set_contents)) {}

            DER_Sequence& operator=(DER_Sequence&& seq) noexcept {
               std::swap(m_type_tag, seq.m_type_tag);
               std::swap(m_class_tag, seq.m_class_tag);
               std::swap(m_sort_contents, seq.m_sort_contents);
               std::swap(m_contents, seq.m_contents);
               std::swap(m_set_contents, seq.m_set_contents);
               return (*this);
            }

            DER_Sequence(const DER_Sequence& seq) = default;
            DER_Sequence& operator=(const DER_Sequence& seq) = default;
            ~DER_Sequence() = default;

         private:
            ASN1_Type m_type_tag;
            ASN1_Class m_class_tag;
            bool m_sort_contents;
            secure_vector<uint8_t> m_contents;
            std::vector<secure_vector<uint8_t>> m_set_contents;
      };

      append_fn m_append_output;
      secure_vector<uint8_t> m_default_outbuf;
      std::vector<DER_Sequence> m_subsequences;
};

}  // namespace Botan

#endif
#ifndef BOTAN_HASH_FUNCTION_BASE_CLASS_H_
#define BOTAN_HASH_FUNCTION_BASE_CLASS_H_


namespace Botan {

/**
* This class represents hash function (message digest) objects
*/
class BOTAN_PUBLIC_API(2, 0) HashFunction : public Buffered_Computation {
   public:
      /**
      * Create an instance based on a name, or return null if the
      * algo/provider combination cannot be found. If provider is
      * empty then best available is chosen.
      */
      static std::unique_ptr<HashFunction> create(std::string_view algo_spec, std::string_view provider = "");

      /**
      * Create an instance based on a name
      * If provider is empty then best available is chosen.
      * @param algo_spec algorithm name
      * @param provider provider implementation to use
      * Throws Lookup_Error if not found.
      */
      static std::unique_ptr<HashFunction> create_or_throw(std::string_view algo_spec, std::string_view provider = "");

      /**
      * List the providers available for a given hash
      * @return list of available providers for this algorithm, empty if not available
      * @param algo_spec algorithm name
      */
      static std::vector<std::string> providers(std::string_view algo_spec);

      /**
      * Return the name of the provider implementing this object
      * @return provider information about this implementation. Default is "base",
      * might also return "sse2", "avx2", "openssl", or some other arbitrary string.
      */
      virtual std::string provider() const { return "base"; }

      /**
      * Reset the state.
      */
      virtual void clear() = 0;

      /**
      * Return the name of this hash function
      * @return the hash function name
      */
      virtual std::string name() const = 0;

      /**
      * Return the internal block size of this hash function
      * @return hash block size as defined for this algorithm
      */
      virtual size_t hash_block_size() const { return 0; }

      /**
      * Return an estimate, in bits, of the security level of this hash
      * function, with respect to collision resistance. For most hashes this is
      * simply half the output length, matching the generic birthday attack.
      * It is lower for hash functions with a known collision attack, and zero
      * for checksums and any hash where finding collisions is trivial.
      */
      virtual size_t security_level() const { return 4 * output_length(); }

      /**
      * Return a new hash object with the same state as *this. This
      * allows computing the hash of several messages with a common
      * prefix more efficiently than would otherwise be possible.
      *
      * This function should be called `clone` but that was already
      * used for the case of returning an uninitialized object.
      * @return new hash object
      */
      virtual std::unique_ptr<HashFunction> copy_state() const = 0;

      /**
      * Create a new uninitialized object of the same type
      * @return new object representing the same algorithm as *this
      */
      virtual std::unique_ptr<HashFunction> new_object() const = 0;

      /**
      * Create a new uninitialized object of the same type
      * @return new object representing the same algorithm as *this
      */
      HashFunction* clone() const { return this->new_object().release(); }
};

}  // namespace Botan

#endif
#ifndef BOTAN_HEX_CODEC_H_
#define BOTAN_HEX_CODEC_H_


namespace Botan {

/**
* Perform hex encoding
* @param output an array of at least input_length*2 bytes
* @param input is some binary data
* @param input_length length of input in bytes
* @param uppercase should output be upper or lower case?
*/
void BOTAN_PUBLIC_API(2, 0)
   hex_encode(char output[], const uint8_t input[], size_t input_length, bool uppercase = true);

/**
* Perform hex encoding
* @param input some input
* @param input_length length of input in bytes
* @param uppercase should output be upper or lower case?
* @return hexadecimal representation of input
*/
std::string BOTAN_PUBLIC_API(2, 0) hex_encode(const uint8_t input[], size_t input_length, bool uppercase = true);

/**
* Perform hex encoding
* @param input some input
* @param uppercase should output be upper or lower case?
* @return hexadecimal representation of input
*/
inline std::string hex_encode(std::span<const uint8_t> input, bool uppercase = true) {
   return hex_encode(input.data(), input.size(), uppercase);
}

/**
* Perform hex decoding
* @param output an array of at least input_length/2 bytes
* @param input some hex input
* @param input_length length of input in bytes
* @param input_consumed is an output parameter which says how many
*        bytes of input were actually consumed. If less than
*        input_length, then the range input[consumed:length]
*        should be passed in later along with more input.
* @param ignore_ws ignore whitespace on input; if false, throw an
                   exception if whitespace is encountered
* @return number of bytes written to output
*/
size_t BOTAN_PUBLIC_API(2, 0)
   hex_decode(uint8_t output[], const char input[], size_t input_length, size_t& input_consumed, bool ignore_ws = true);

/**
* Perform hex decoding
* @param output an array of at least input_length/2 bytes
* @param input some hex input
* @param input_length length of input in bytes
* @param ignore_ws ignore whitespace on input; if false, throw an
                   exception if whitespace is encountered
* @return number of bytes written to output
*/
size_t BOTAN_PUBLIC_API(2, 0)
   hex_decode(uint8_t output[], const char input[], size_t input_length, bool ignore_ws = true);

/**
* Perform hex decoding
* @param output an array of at least input_length/2 bytes
* @param input some hex input
* @param ignore_ws ignore whitespace on input; if false, throw an
                   exception if whitespace is encountered
* @return number of bytes written to output
*/
size_t BOTAN_PUBLIC_API(3, 0) hex_decode(uint8_t output[], std::string_view input, bool ignore_ws = true);

/**
* Perform hex decoding
* @param output a contiguous byte buffer of at least input_length/2 bytes
* @param input some hex input
* @param ignore_ws ignore whitespace on input; if false, throw an
*                  exception if whitespace is encountered
* @return number of bytes written to output
*/
size_t BOTAN_PUBLIC_API(3, 0) hex_decode(std::span<uint8_t> output, std::string_view input, bool ignore_ws = true);

/**
* Perform hex decoding
* @param input some hex input
* @param input_length the length of input in bytes
* @param ignore_ws ignore whitespace on input; if false, throw an
                   exception if whitespace is encountered
* @return decoded hex output
*/
std::vector<uint8_t> BOTAN_PUBLIC_API(2, 0) hex_decode(const char input[], size_t input_length, bool ignore_ws = true);

/**
* Perform hex decoding
* @param input some hex input
* @param ignore_ws ignore whitespace on input; if false, throw an
                   exception if whitespace is encountered
* @return decoded hex output
*/
std::vector<uint8_t> BOTAN_PUBLIC_API(3, 0) hex_decode(std::string_view input, bool ignore_ws = true);

/**
* Perform hex decoding
* @param input some hex input
* @param input_length the length of input in bytes
* @param ignore_ws ignore whitespace on input; if false, throw an
                   exception if whitespace is encountered
* @return decoded hex output
*/
secure_vector<uint8_t> BOTAN_PUBLIC_API(2, 0)
   hex_decode_locked(const char input[], size_t input_length, bool ignore_ws = true);

/**
* Perform hex decoding
* @param input some hex input
* @param ignore_ws ignore whitespace on input; if false, throw an
                   exception if whitespace is encountered
* @return decoded hex output
*/
secure_vector<uint8_t> BOTAN_PUBLIC_API(3, 0) hex_decode_locked(std::string_view input, bool ignore_ws = true);

}  // namespace Botan

#endif
#ifndef BOTAN_KDF_BASE_H_
#define BOTAN_KDF_BASE_H_


namespace Botan {

/**
* Key Derivation Function
*/
class BOTAN_PUBLIC_API(2, 0) KDF /* NOLINT(*-special-member-functions*) */ {
   public:
      virtual ~KDF() = default;

      /**
      * Create an instance based on a name
      * If provider is empty then best available is chosen.
      * @param algo_spec algorithm name
      * @param provider provider implementation to choose
      * @return a null pointer if the algo/provider combination cannot be found
      */
      static std::unique_ptr<KDF> create(std::string_view algo_spec, std::string_view provider = "");

      /**
      * Create an instance based on a name, or throw if the
      * algo/provider combination cannot be found. If provider is
      * empty then best available is chosen.
      */
      static std::unique_ptr<KDF> create_or_throw(std::string_view algo_spec, std::string_view provider = "");

      /**
      * List the providers available for a given KDF
      * @return list of available providers for this algorithm, empty if not available
      */
      static std::vector<std::string> providers(std::string_view algo_spec);

      /**
      * Return the name of this KDF
      * @return KDF name
      */
      virtual std::string name() const = 0;

      /**
      * Derive a key
      * @param key buffer holding the derived key, must be of length key_len
      * @param key_len the desired output length in bytes
      * @param secret the secret input
      * @param secret_len size of secret in bytes
      * @param salt a diversifier
      * @param salt_len size of salt in bytes
      * @param label purpose for the derived keying material
      * @param label_len size of label in bytes
      */
      BOTAN_DEPRECATED("Use KDF::derive_key")
      void kdf(uint8_t key[],
               size_t key_len,
               const uint8_t secret[],
               size_t secret_len,
               const uint8_t salt[],
               size_t salt_len,
               const uint8_t label[],
               size_t label_len) const {
         derive_key({key, key_len}, {secret, secret_len}, {salt, salt_len}, {label, label_len});
      }

      /**
      * Derive a key
      * @param key_len the desired output length in bytes
      * @param secret the secret input
      * @param secret_len size of secret in bytes
      * @param salt a diversifier
      * @param salt_len size of salt in bytes
      * @param label purpose for the derived keying material
      * @param label_len size of label in bytes
      * @return the derived key
      */
      template <concepts::resizable_byte_buffer T = secure_vector<uint8_t>>
      BOTAN_DEPRECATED("Use std::span or std::string_view overloads")
      T derive_key(size_t key_len,
                   const uint8_t secret[],
                   size_t secret_len,
                   const uint8_t salt[],
                   size_t salt_len,
                   const uint8_t label[] = nullptr,
                   size_t label_len = 0) const {
         return derive_key<T>(key_len, {secret, secret_len}, {salt, salt_len}, {label, label_len});
      }

      /**
      * Derive a key
      * @param key_len the desired output length in bytes
      * @param secret the secret input
      * @param salt a diversifier
      * @param label purpose for the derived keying material
      * @return the derived key
      */
      template <concepts::resizable_byte_buffer T = secure_vector<uint8_t>>
      T derive_key(size_t key_len,
                   std::span<const uint8_t> secret,
                   std::string_view salt = "",
                   std::string_view label = "") const {
         return derive_key<T>(key_len, secret, _as_span(salt), _as_span(label));
      }

      /**
      * Derive a key
      * @param key the output buffer for the to-be-derived key
      * @param secret the secret input
      * @param salt a diversifier
      * @param label purpose for the derived keying material
      */
      void derive_key(std::span<uint8_t> key,
                      std::span<const uint8_t> secret,
                      std::span<const uint8_t> salt,
                      std::span<const uint8_t> label) const {
         perform_kdf(key, secret, salt, label);
      }

      /**
      * Derive a key
      * @param key_len the desired output length in bytes
      * @param secret the secret input
      * @param salt a diversifier
      * @param label purpose for the derived keying material
      * @return the derived key
      */
      template <concepts::resizable_byte_buffer T = secure_vector<uint8_t>>
      T derive_key(size_t key_len,
                   std::span<const uint8_t> secret,
                   std::span<const uint8_t> salt,
                   std::span<const uint8_t> label) const {
         T key(key_len);
         perform_kdf(key, secret, salt, label);
         return key;
      }

      /**
      * Derive a key
      * @param key_len the desired output length in bytes
      * @param secret the secret input
      * @param salt a diversifier
      * @param salt_len size of salt in bytes
      * @param label purpose for the derived keying material
      * @return the derived key
      */
      template <concepts::resizable_byte_buffer T = secure_vector<uint8_t>>
      BOTAN_DEPRECATED("Use std::span or std::string_view overloads")
      T derive_key(size_t key_len,
                   std::span<const uint8_t> secret,
                   const uint8_t salt[],
                   size_t salt_len,
                   std::string_view label = "") const {
         return derive_key<T>(key_len, secret, {salt, salt_len}, _as_span(label));
      }

      /**
      * Derive a key
      * @param key_len the desired output length in bytes
      * @param secret the secret input
      * @param secret_len size of secret in bytes
      * @param salt a diversifier
      * @param label purpose for the derived keying material
      * @return the derived key
      */
      template <concepts::resizable_byte_buffer T = secure_vector<uint8_t>>
      BOTAN_DEPRECATED("Use std::span or std::string_view overloads")
      T derive_key(size_t key_len,
                   const uint8_t secret[],
                   size_t secret_len,
                   std::string_view salt = "",
                   std::string_view label = "") const {
         return derive_key<T>(key_len, {secret, secret_len}, _as_span(salt), _as_span(label));
      }

      /**
      * Derive a key
      * @tparam key_len the desired output length in bytes
      * @param secret the secret input
      * @param salt a diversifier
      * @param label purpose for the derived keying material
      * @return the derived key
      */
      template <size_t key_len>
      std::array<uint8_t, key_len> derive_key(std::span<const uint8_t> secret,
                                              std::span<const uint8_t> salt = {},
                                              std::span<const uint8_t> label = {}) {
         std::array<uint8_t, key_len> key{};
         perform_kdf(key, secret, salt, label);
         return key;
      }

      /**
      * Derive a key
      * @tparam key_len the desired output length in bytes
      * @param secret the secret input
      * @param salt a diversifier
      * @param label purpose for the derived keying material
      * @return the derived key
      */
      template <size_t key_len>
      std::array<uint8_t, key_len> derive_key(std::span<const uint8_t> secret,
                                              std::span<const uint8_t> salt = {},
                                              std::string_view label = "") {
         return derive_key<key_len>(secret, salt, _as_span(label));
      }

      /**
      * Derive a key
      * @tparam key_len the desired output length in bytes
      * @param secret the secret input
      * @param salt a diversifier
      * @param label purpose for the derived keying material
      * @return the derived key
      */
      template <size_t key_len>
      std::array<uint8_t, key_len> derive_key(std::span<const uint8_t> secret,
                                              std::string_view salt = "",
                                              std::string_view label = "") {
         return derive_key<key_len>(secret, _as_span(salt), _as_span(label));
      }

      /**
      * Create a new uninitialized object of the same type
      * @return new object representing the same algorithm as *this
      */
      virtual std::unique_ptr<KDF> new_object() const = 0;

      /**
      * Create a new uninitialized object of the same type
      * @return new object representing the same algorithm as *this
      */
      KDF* clone() const { return this->new_object().release(); }

   protected:
      /**
      * Internal customization point for subclasses
      *
      * The byte size of the @p key span is the number of bytes to be produced
      * by the concrete key derivation function.
      *
      * @param key the output buffer for the to-be-derived key
      * @param secret the secret input
      * @param salt a diversifier
      * @param label purpose for the derived keying material
      */
      virtual void perform_kdf(std::span<uint8_t> key,
                               std::span<const uint8_t> secret,
                               std::span<const uint8_t> salt,
                               std::span<const uint8_t> label) const = 0;

   private:
      static std::span<const uint8_t> _as_span(std::string_view s);
};

/**
* Factory method for KDF (key derivation function)
* @param algo_spec the name of the KDF to create
* @return pointer to newly allocated object of that type
*
* Prefer KDF::create
*/
BOTAN_DEPRECATED("Use KDF::create")

inline KDF* get_kdf(std::string_view algo_spec) {
   if(algo_spec == "Raw") {
      return nullptr;
   }

   return KDF::create_or_throw(algo_spec).release();
}

}  // namespace Botan

#endif
#ifndef BOTAN_MESSAGE_AUTH_CODE_BASE_H_
#define BOTAN_MESSAGE_AUTH_CODE_BASE_H_

#ifndef BOTAN_SYMMETRIC_ALGORITHM_H_
#define BOTAN_SYMMETRIC_ALGORITHM_H_


namespace Botan {

class OctetString;

/**
* Represents the length requirements on an algorithm key
*/
class BOTAN_PUBLIC_API(2, 0) Key_Length_Specification final {
   public:
      /**
      * Constructor for fixed length keys
      * @param keylen the supported key length
      */
      explicit Key_Length_Specification(size_t keylen) : m_min_keylen(keylen), m_max_keylen(keylen), m_keylen_mod(1) {}

      /**
      * Constructor for variable length keys
      * @param min_k the smallest supported key length
      * @param max_k the largest supported key length
      * @param k_mod the number of bytes the key must be a multiple of
      */
      Key_Length_Specification(size_t min_k, size_t max_k, size_t k_mod = 1) :
            m_min_keylen(min_k), m_max_keylen(max_k > 0 ? max_k : min_k), m_keylen_mod(k_mod) {}

      /**
      * Test if a key length is acceptable
      * @param length is a key length in bytes
      * @return true iff this length is a valid length for this algo
      */
      bool valid_keylength(size_t length) const {
         return ((length >= m_min_keylen) && (length <= m_max_keylen) && (length % m_keylen_mod == 0));
      }

      /**
      * Return the smallest acceptable key length
      * @return minimum key length in bytes
      */
      size_t minimum_keylength() const { return m_min_keylen; }

      /**
      * Return the largest acceptable key length
      * @return maximum key length in bytes
      */
      size_t maximum_keylength() const { return m_max_keylen; }

      /**
      * Return the granularity of acceptable key lengths
      * @return key length multiple in bytes
      */
      size_t keylength_multiple() const { return m_keylen_mod; }

      /**
      * Scale all length requirements by a factor
      * Multiplies all length requirements with the given factor
      * @param n the multiplication factor
      * @return a key length specification multiplied by the factor
      */
      Key_Length_Specification multiple(size_t n) const {
         return Key_Length_Specification(n * m_min_keylen, n * m_max_keylen, n * m_keylen_mod);
      }

   private:
      size_t m_min_keylen, m_max_keylen, m_keylen_mod;
};

/**
* This class represents a symmetric algorithm object.
*/
class BOTAN_PUBLIC_API(2, 0) SymmetricAlgorithm {
   public:
      /**
      * Default constructor
      */
      SymmetricAlgorithm() = default;

      virtual ~SymmetricAlgorithm() = default;

      /**
      * Copy constructor
      */
      SymmetricAlgorithm(const SymmetricAlgorithm& other) = default;

      /**
      * Move constructor
      */
      SymmetricAlgorithm(SymmetricAlgorithm&& other) = default;

      /**
      * Copy assignment
      * @return reference to this
      */
      SymmetricAlgorithm& operator=(const SymmetricAlgorithm& other) = default;

      /**
      * Move assignment
      * @return reference to this
      */
      SymmetricAlgorithm& operator=(SymmetricAlgorithm&& other) = default;

      /**
      * Reset the internal state. This includes not just the key, but
      * any partial message that may have been in process.
      */
      virtual void clear() = 0;

      /**
      * Return the key lengths supported by this algorithm
      * @return object describing limits on key size
      */
      virtual Key_Length_Specification key_spec() const = 0;

      /**
      * Return the largest acceptable key length
      * @return maximum allowed key length
      */
      size_t maximum_keylength() const { return key_spec().maximum_keylength(); }

      /**
      * Return the smallest acceptable key length
      * @return minimum allowed key length
      */
      size_t minimum_keylength() const { return key_spec().minimum_keylength(); }

      /**
      * Check whether a given key length is valid for this algorithm.
      * @param length the key length to be checked.
      * @return true if the key length is valid.
      */
      bool valid_keylength(size_t length) const { return key_spec().valid_keylength(length); }

      /**
      * Set the symmetric key of this object.
      * @param key the SymmetricKey to be set.
      */
      void set_key(const OctetString& key);

      /**
      * Set the symmetric key of this object.
      * @param key the contiguous byte range to be set.
      */
      void set_key(std::span<const uint8_t> key);

      /**
      * Set the symmetric key of this object.
      * @param key the to be set as a byte array.
      * @param length in bytes of key param
      */
      void set_key(const uint8_t key[], size_t length) { set_key(std::span{key, length}); }

      /**
      * Return the name of this algorithm
      * @return the algorithm name
      */
      virtual std::string name() const = 0;

      /**
      * Test whether a key has been set on this object
      * @return true if a key has been set on this object
      */
      virtual bool has_keying_material() const = 0;

   protected:
      /**
      * Throw Key_Not_Set unless a key has been set on this object
      */
      void assert_key_material_set() const { assert_key_material_set(has_keying_material()); }

      /**
      * Throw Key_Not_Set unless the predicate holds
      * @param predicate if false, a Key_Not_Set exception is thrown
      */
      void assert_key_material_set(bool predicate) const {
         if(!predicate) {
            throw_key_not_set_error();
         }
      }

   private:
      void throw_key_not_set_error() const;

      /**
      * Run the key schedule
      * @param key the key
      */
      virtual void key_schedule(std::span<const uint8_t> key) = 0;
};

}  // namespace Botan

#endif

namespace Botan {

/**
* This class represents Message Authentication Code (MAC) objects.
*/
class BOTAN_PUBLIC_API(2, 0) MessageAuthenticationCode : public Buffered_Computation,
                                                         public SymmetricAlgorithm {
   public:
      /**
      * Create an instance based on a name
      * If provider is empty then best available is chosen.
      * @param algo_spec algorithm name
      * @param provider provider implementation to use
      * @return a null pointer if the algo/provider combination cannot be found
      */
      static std::unique_ptr<MessageAuthenticationCode> create(std::string_view algo_spec,
                                                               std::string_view provider = "");

      /**
      * Create an instance based on a name, throwing if it is not available
      * Create an instance based on a name
      * If provider is empty then best available is chosen.
      * @param algo_spec algorithm name
      * @param provider provider implementation to use
      * Throws a Lookup_Error if algo/provider combination cannot be found
      */
      static std::unique_ptr<MessageAuthenticationCode> create_or_throw(std::string_view algo_spec,
                                                                        std::string_view provider = "");

      /**
      * List the providers available for a given MAC
      * @return list of available providers for this algorithm, empty if not available
      */
      static std::vector<std::string> providers(std::string_view algo_spec);

      /**
      * Prepare for processing a message under the specified nonce
      * Calling start() abandons any partial message and begins a new one.
      *
      * Most MACs neither require nor support a nonce; for these algorithms
      * calling start() is optional and calling it with anything other than
      * an empty string is an error. One MAC which *requires* a per-message
      * nonce be specified is GMAC.
      *
      * Default implementation simply rejects all non-empty nonces
      * since most hash/MAC algorithms do not support randomization
      *
      * @param nonce the message nonce bytes
      */
      void start(std::span<const uint8_t> nonce) { start_msg(nonce); }

      /**
      * Begin processing a message.
      * @param nonce the per message nonce
      * @param nonce_len length of nonce
      */
      void start(const uint8_t nonce[], size_t nonce_len) { start_msg({nonce, nonce_len}); }

      /**
      * Begin processing a message.
      */
      void start() { return start_msg({}); }

      /**
      * Verify a MAC.
      * @param in the MAC to verify as a byte array
      * @param length the length of param in
      * @return true if the MAC is valid, false otherwise
      */
      bool verify_mac(const uint8_t in[], size_t length) { return verify_mac_result({in, length}); }

      /**
      * Verify a MAC.
      * @param in the MAC to verify as a byte array
      * @return true if the MAC is valid, false otherwise
      */
      bool verify_mac(std::span<const uint8_t> in) { return verify_mac_result(in); }

      /**
      * Create a new uninitialized object of the same type
      * @return new object representing the same algorithm as *this
      */
      virtual std::unique_ptr<MessageAuthenticationCode> new_object() const = 0;

      /**
      * Get a new object representing the same algorithm as *this
      */
      MessageAuthenticationCode* clone() const { return this->new_object().release(); }

      /**
      * Return the name of the provider implementing this object
      * @return provider information about this implementation. Default is "base",
      * might also return "sse2", "avx2", "openssl", or some other arbitrary string.
      */
      virtual std::string provider() const { return "base"; }

      /**
      * @return if a fresh key must be set for each message that is processed.
      *
      * This is required for certain polynomial-based MACs which are insecure
      * if a key is ever reused for two different messages.
      */
      virtual bool fresh_key_required_per_message() const { return false; }

   protected:
      /**
      * Prepare for processing a message under the specified nonce
      *
      * This should reset any state associated with any message currently being
      * processed.
      */
      virtual void start_msg(std::span<const uint8_t> nonce) = 0;

      /**
      * Verify the MACs final result
      */
      virtual bool verify_mac_result(std::span<const uint8_t> in);
};

/**
* A shorter alias for MessageAuthenticationCode
*/
typedef MessageAuthenticationCode MAC;

}  // namespace Botan

#endif
#ifndef BOTAN_MEMORY_OPS_H_
#define BOTAN_MEMORY_OPS_H_

#ifndef BOTAN_RANGE_CONCEPTS_H_
#define BOTAN_RANGE_CONCEPTS_H_


BOTAN_FUTURE_INTERNAL_HEADER(range_concepts.h)

namespace Botan::ranges {

/**
 * Models a std::ranges::contiguous_range that (optionally) restricts its
 * value_type to ValueT. In other words: a stretch of contiguous memory of
 * a certain type (optional ValueT).
 */
template <typename T, typename ValueT = std::ranges::range_value_t<T>>
concept contiguous_range = std::ranges::contiguous_range<T> && std::same_as<ValueT, std::ranges::range_value_t<T>>;

/**
 * Models a std::ranges::contiguous_range that satisfies
 * std::ranges::output_range with an arbitrary value_type. In other words: a
 * stretch of contiguous memory of a certain type (optional ValueT) that can be
 * written to.
 */
template <typename T, typename ValueT = std::ranges::range_value_t<T>>
concept contiguous_output_range = contiguous_range<T, ValueT> && std::ranges::output_range<T, ValueT>;

/**
 * Models a range that can be turned into a std::span<>. Typically, this is some
 * form of ranges::contiguous_range.
 */
template <typename T>
concept spanable_range = std::constructible_from<std::span<const std::ranges::range_value_t<T>>, T>;

/**
 * Models a range that can be turned into a std::span<> with a static extent.
 * Typically, this is a std::array or a std::span derived from an array.
 */
// clang-format off
template <typename T>
concept statically_spanable_range = spanable_range<T> &&
                                    decltype(std::span{std::declval<T&>()})::extent != std::dynamic_extent;

// clang-format on

/**
 * Find the length in bytes of a given contiguous range @p r.
 */
inline constexpr size_t size_bytes(const spanable_range auto& r) {
   return std::span{r}.size_bytes();
}

/**
* Throws an exception indicating that the attempted read or write was invalid
*/
[[noreturn]] void BOTAN_UNSTABLE_API memory_region_size_violation();

/**
 * Check that a given range @p r has a certain statically-known byte length. If
 * the range's extent is known at compile time, this is a static check,
 * otherwise a runtime argument check will be added.
 *
 * @throws Invalid_Argument  if range @p r has a dynamic extent and does not
 *                           feature the expected byte length.
 */
template <size_t expected, spanable_range R>
inline constexpr void assert_exact_byte_length(const R& r) {
   const std::span s{r};
   if constexpr(statically_spanable_range<R>) {
      static_assert(s.size_bytes() == expected, "memory region does not have expected byte lengths");
   } else {
      if(s.size_bytes() != expected) {
         memory_region_size_violation();
      }
   }
}

/**
 * Check that a list of ranges (in @p r0 and @p rs) all have the same byte
 * lengths. If the first range's extent is known at compile time, this will be a
 * static check for all other ranges whose extents are known at compile time,
 * otherwise a runtime argument check will be added.
 *
 * @throws Invalid_Argument  if any range has a dynamic extent and not all
 *                           ranges feature the same byte length.
 */
template <spanable_range R0, spanable_range... Rs>
inline constexpr void assert_equal_byte_lengths(const R0& r0, const Rs&... rs)
   requires(sizeof...(Rs) > 0)
{
   const std::span s0{r0};

   if constexpr(statically_spanable_range<R0>) {
      constexpr size_t expected_size = s0.size_bytes();
      (assert_exact_byte_length<expected_size>(rs), ...);
   } else {
      const size_t expected_size = s0.size_bytes();
      const bool correct_size =
         ((std::span<const std::ranges::range_value_t<Rs>>{rs}.size_bytes() == expected_size) && ...);

      if(!correct_size) {
         memory_region_size_violation();
      }
   }
}

}  // namespace Botan::ranges

#endif

BOTAN_FUTURE_INTERNAL_HEADER(mem_ops.h)

/*
The header mem_ops.h previously included the contents of allocator.h

Library code should always include allocator.h to see these
declarations; however when we are not building the library continue to
include the header here to avoid breaking application code.
*/
#if !defined(BOTAN_IS_BEING_BUILT)
#endif

namespace Botan {

/**
* Scrub memory contents in a way that a compiler should not elide,
* using some system specific technique. Note that this function might
* not zero the memory (for example, in some hypothetical
* implementation it might combine the memory contents with the output
* of a system PRNG), but if you can detect any difference in behavior
* at runtime then the clearing is side-effecting and you can just
* use `clear_mem`.
*
* Use this function to scrub memory just before deallocating it, or on
* a stack buffer before returning from the function.
*
* @param ptr a pointer to memory to scrub
* @param n the number of bytes pointed to by ptr
*/
BOTAN_PUBLIC_API(2, 0) void secure_scrub_memory(void* ptr, size_t n);

/**
* Zero memory contents in a way that a compiler should not elide,
* using some system specific technique.
*
* @param data  the data region to be scrubbed
*/
void secure_scrub_memory(ranges::contiguous_output_range auto&& data) {
   secure_scrub_memory(std::ranges::data(data), ranges::size_bytes(data));
}

/**
* Memory comparison, input insensitive
* @param x a pointer to an array
* @param y a pointer to another array
* @param len the number of Ts in x and y
* @return 0xFF iff x[i] == y[i] forall i in [0...n) or 0x00 otherwise
*/
BOTAN_DEPRECATED("This function is deprecated, use constant_time_compare()")
BOTAN_PUBLIC_API(2, 9) uint8_t ct_compare_u8(const uint8_t x[], const uint8_t y[], size_t len);

/**
 * Memory comparison, input insensitive
 * @param x a range of bytes
 * @param y another range of bytes
 * @return true iff x and y have equal lengths and x[i] == y[i] forall i in [0...n)
 */
BOTAN_PUBLIC_API(3, 3) bool constant_time_compare(std::span<const uint8_t> x, std::span<const uint8_t> y);

/**
* Memory comparison, input insensitive
* @param x a pointer to an array
* @param y a pointer to another array
* @param len the number of Ts in x and y
* @return true iff x[i] == y[i] forall i in [0...n)
*/
inline bool constant_time_compare(const uint8_t x[], const uint8_t y[], size_t len) {
   // simply assumes that *x and *y point to len allocated bytes at least
   return constant_time_compare({x, len}, {y, len});
}

/**
* Zero out some bytes. Warning: use secure_scrub_memory instead if the
* memory is about to be freed or otherwise the compiler thinks it can
* elide the writes.
*
* @param ptr a pointer to memory to zero
* @param bytes the number of bytes to zero in ptr
*/
inline constexpr void clear_bytes(void* ptr, size_t bytes) {
   if(bytes > 0) {
      std::memset(ptr, 0, bytes);
   }
}

/**
* Zero memory before use. This simply calls memset and should not be
* used in cases where the compiler cannot see the call as a
* side-effecting operation (for example, if calling clear_mem before
* deallocating memory, the compiler would be allowed to omit the call
* to memset entirely under the as-if rule.)
*
* @param ptr a pointer to an array of Ts to zero
* @param n the number of Ts pointed to by ptr
*/
template <typename T>
inline constexpr void clear_mem(T* ptr, size_t n) {
   clear_bytes(ptr, sizeof(T) * n);
}

/**
* Zero memory before use. This simply calls memset and should not be
* used in cases where the compiler cannot see the call as a
* side-effecting operation.
*
* @param mem a contiguous range of Ts to zero
*/
template <ranges::contiguous_output_range R>
inline constexpr void clear_mem(R&& mem)  // NOLINT(*-missing-std-forward)
   requires std::is_trivially_copyable_v<std::ranges::range_value_t<R>>
{
   clear_bytes(std::ranges::data(mem), ranges::size_bytes(mem));
}

/**
* Copy memory
* @param out the destination array
* @param in the source array
* @param n the number of elements of in/out
*/
template <typename T>
   requires std::is_trivial_v<std::decay_t<T>>
inline constexpr void copy_mem(T* out, const T* in, size_t n) {
   BOTAN_ASSERT_IMPLICATION(n > 0, in != nullptr && out != nullptr, "If n > 0 then args are not null");

   if(in != nullptr && out != nullptr && n > 0) {
      std::memmove(out, in, sizeof(T) * n);
   }
}

/**
* Copy memory
* @param out the destination array
* @param in the source array
*/
template <ranges::contiguous_output_range OutR, ranges::contiguous_range InR>
   requires std::is_same_v<std::ranges::range_value_t<OutR>, std::ranges::range_value_t<InR>> &&
            std::is_trivially_copyable_v<std::ranges::range_value_t<InR>>
inline constexpr void copy_mem(OutR&& out /* NOLINT(*-std-forward) */, const InR& in) {
   ranges::assert_equal_byte_lengths(out, in);
   if(std::is_constant_evaluated()) {
      std::copy(std::ranges::begin(in), std::ranges::end(in), std::ranges::begin(out));
   } else if(ranges::size_bytes(out) > 0) {
      std::memmove(std::ranges::data(out), std::ranges::data(in), ranges::size_bytes(out));
   }
}

/**
 * Copy a range of a trivially copyable type into another range of trivially
 * copyable type of matching byte length.
 */
template <ranges::contiguous_output_range ToR, ranges::contiguous_range FromR>
   requires std::is_trivially_copyable_v<std::ranges::range_value_t<FromR>> &&
            std::is_trivially_copyable_v<std::ranges::range_value_t<ToR>>
inline constexpr void typecast_copy(ToR&& out /* NOLINT(*-std-forward) */, const FromR& in) {
   ranges::assert_equal_byte_lengths(out, in);
   std::memcpy(std::ranges::data(out), std::ranges::data(in), ranges::size_bytes(out));
}

/**
 * Copy a range of trivially copyable type into an instance of trivially
 * copyable type with matching length.
 */
template <typename ToT, ranges::contiguous_range FromR>
   requires std::is_trivially_copyable_v<std::ranges::range_value_t<FromR>> && std::is_trivially_copyable_v<ToT> &&
            (!std::ranges::range<ToT>)
inline constexpr void typecast_copy(ToT& out, const FromR& in) {
   typecast_copy(std::span<ToT, 1>(&out, 1), in);
}

/**
 * Copy an instance of trivially copyable type into a range of trivially
 * copyable type with matching length.
 */
template <ranges::contiguous_output_range ToR, typename FromT>
   requires std::is_trivially_copyable_v<FromT> &&
            (!std::ranges::range<FromT>) && std::is_trivially_copyable_v<std::ranges::range_value_t<ToR>>
inline constexpr void typecast_copy(ToR&& out /* NOLINT(*-std-forward) */, const FromT& in) {
   typecast_copy(out, std::span<const FromT, 1>(&in, 1));
}

/**
 * Create a trivial type by bit-casting a range of trivially copyable type with
 * matching length into it.
 */
template <typename ToT, ranges::contiguous_range FromR>
   requires std::is_default_constructible_v<ToT> && std::is_trivially_copyable_v<ToT> &&
            std::is_trivially_copyable_v<std::ranges::range_value_t<FromR>>
inline constexpr ToT typecast_copy(const FromR& src) {
   ToT dst;  // NOLINT(*-member-init)
   typecast_copy(dst, src);
   return dst;
}

/**
* Copy the bytes of an array of trivially copyable objects into a byte array
* @param out the output byte array, must have room for sizeof(T)*N bytes
* @param in the input array
* @param N the number of elements in the input array
*/
// TODO: deprecate and replace
template <typename T>
inline constexpr void typecast_copy(uint8_t out[], T in[], size_t N)
   requires std::is_trivially_copyable_v<T>
{
   // asserts that *in and *out point to the correct amount of memory
   typecast_copy(std::span<uint8_t>(out, sizeof(T) * N), std::span<const T>(in, N));
}

/**
* Reinterpret a byte array as an array of trivial objects
* @param out the output array, must have room for N elements
* @param in the input byte array, must hold sizeof(T)*N bytes
* @param N the number of elements to produce
*/
// TODO: deprecate and replace
template <typename T>
inline constexpr void typecast_copy(T out[], const uint8_t in[], size_t N)
   requires std::is_trivial_v<T>
{
   // asserts that *in and *out point to the correct amount of memory
   typecast_copy(std::span<T>(out, N), std::span<const uint8_t>(in, N * sizeof(T)));
}

/**
* Copy the bytes of a single object into a byte array
* @param out the output byte array, must have room for sizeof(T) bytes
* @param in the object to copy from
*/
// TODO: deprecate and replace
template <typename T>
inline constexpr void typecast_copy(uint8_t out[], const T& in) {
   // asserts that *out points to the correct amount of memory
   typecast_copy(std::span<uint8_t, sizeof(T)>(out, sizeof(T)), in);
}

/**
* Reinterpret a byte array as a single trivial object
* @param out the object to copy into
* @param in the input byte array, must hold sizeof(T) bytes
*/
// TODO: deprecate and replace
template <typename T>
   requires std::is_trivial_v<std::decay_t<T>>
inline constexpr void typecast_copy(T& out, const uint8_t in[]) {
   // asserts that *in points to the correct amount of memory
   typecast_copy(out, std::span<const uint8_t, sizeof(T)>(in, sizeof(T)));
}

/**
* Reinterpret a byte array as a single trivial object
* @param src the input byte array, must hold sizeof(To) bytes
* @return the object read from src
*/
// TODO: deprecate and replace
template <typename To>
   requires std::is_trivial_v<To>
inline constexpr To typecast_copy(const uint8_t src[]) noexcept {
   // asserts that *src points to the correct amount of memory
   return typecast_copy<To>(std::span<const uint8_t, sizeof(To)>(src, sizeof(To)));
}

#if !defined(BOTAN_IS_BEING_BUILT)
/**
* Set memory to a fixed value
* @param ptr a pointer to an array of bytes
* @param n the number of Ts pointed to by ptr
* @param val the value to set each byte to
*/
BOTAN_DEPRECATED("This function is deprecated") inline constexpr void set_mem(uint8_t* ptr, size_t n, uint8_t val) {
   if(n > 0) {
      std::memset(ptr, val, n);
   }
}
#endif

#if !defined(BOTAN_IS_BEING_BUILT)
/**
* Cast a char pointer to a uint8_t pointer
* @param s the pointer to cast
* @return s viewed as a byte pointer
*/
inline const uint8_t* cast_char_ptr_to_uint8(const char* s) {
   return reinterpret_cast<const uint8_t*>(s);
}

/**
* Cast a char pointer to a uint8_t pointer
* @param s the pointer to cast
* @return s viewed as a byte pointer
*/
inline uint8_t* cast_char_ptr_to_uint8(char* s) {
   return reinterpret_cast<uint8_t*>(s);
}
#endif

/**
* Cast a uint8_t pointer to a char pointer
* @param b the pointer to cast
* @return b viewed as a char pointer
*/
inline const char* cast_uint8_ptr_to_char(const uint8_t* b) {
   return reinterpret_cast<const char*>(b);
}

/**
* Cast a uint8_t pointer to a char pointer
* @param b the pointer to cast
* @return b viewed as a char pointer
*/
inline char* cast_uint8_ptr_to_char(uint8_t* b) {
   return reinterpret_cast<char*>(b);
}

#if !defined(BOTAN_IS_BEING_BUILT)
/**
* Memory comparison, input insensitive
* @param p1 a pointer to an array
* @param p2 a pointer to another array
* @param n the number of Ts in p1 and p2
* @return true iff p1[i] == p2[i] forall i in [0...n)
*/
template <typename T>
BOTAN_DEPRECATED("This function is deprecated")
inline bool same_mem(const T* p1, const T* p2, size_t n) {
   volatile T difference = 0;

   for(size_t i = 0; i != n; ++i) {
      difference = difference | (p1[i] ^ p2[i]);
   }

   return difference == 0;
}
#endif

#if !defined(BOTAN_IS_BEING_BUILT)

/**
* Copy into a buffer at an offset, truncating to the space available
* @param buf the buffer to write into
* @param buf_offset the offset in buf to write at
* @param input the elements to copy
* @param input_length the number of elements in input
* @return the number of elements actually copied
*/
template <typename T, typename Alloc>
BOTAN_DEPRECATED("The buffer_insert functions are deprecated")
size_t buffer_insert(std::vector<T, Alloc>& buf, size_t buf_offset, const T input[], size_t input_length) {
   BOTAN_ASSERT_NOMSG(buf_offset <= buf.size());
   const size_t to_copy = std::min(input_length, buf.size() - buf_offset);
   if(to_copy > 0) {
      copy_mem(&buf[buf_offset], input, to_copy);
   }
   return to_copy;
}

/**
* Copy into a buffer at an offset, truncating to the space available
* @param buf the buffer to write into
* @param buf_offset the offset in buf to write at
* @param input the elements to copy
* @return the number of elements actually copied
*/
template <typename T, typename Alloc, typename Alloc2>
BOTAN_DEPRECATED("The buffer_insert functions are deprecated")
size_t buffer_insert(std::vector<T, Alloc>& buf, size_t buf_offset, const std::vector<T, Alloc2>& input) {
   BOTAN_ASSERT_NOMSG(buf_offset <= buf.size());
   const size_t to_copy = std::min(input.size(), buf.size() - buf_offset);
   if(to_copy > 0) {
      copy_mem(&buf[buf_offset], input.data(), to_copy);
   }
   return to_copy;
}

#endif

/**
* XOR arrays. Postcondition out[i] = in[i] ^ out[i] forall i = 0...length
* @param out the input/output range
* @param in the read-only input range
*/
inline constexpr void xor_buf(ranges::contiguous_output_range<uint8_t> auto&& out,
                              ranges::contiguous_range<uint8_t> auto&& in) {
   ranges::assert_equal_byte_lengths(out, in);

   std::span<uint8_t> o(out);
   std::span<const uint8_t> i(in);

   for(; o.size_bytes() >= 32; o = o.subspan(32), i = i.subspan(32)) {
      auto x = typecast_copy<std::array<uint64_t, 4>>(o.template first<32>());
      const auto y = typecast_copy<std::array<uint64_t, 4>>(i.template first<32>());

      x[0] ^= y[0];
      x[1] ^= y[1];
      x[2] ^= y[2];
      x[3] ^= y[3];

      typecast_copy(o.template first<32>(), x);
   }

   for(size_t off = 0; off != o.size_bytes(); ++off) {
      o[off] ^= i[off];
   }
}

/**
* XOR arrays. Postcondition out[i] = in1[i] ^ in2[i] forall i = 0...length
* @param out the output range
* @param in1 the first input range
* @param in2 the second input range
*/
inline constexpr void xor_buf(ranges::contiguous_output_range<uint8_t> auto&& out,
                              ranges::contiguous_range<uint8_t> auto&& in1,
                              ranges::contiguous_range<uint8_t> auto&& in2) {
   ranges::assert_equal_byte_lengths(out, in1, in2);

   std::span o{out};
   std::span i1{in1};
   std::span i2{in2};

   for(; o.size_bytes() >= 32; o = o.subspan(32), i1 = i1.subspan(32), i2 = i2.subspan(32)) {
      auto x = typecast_copy<std::array<uint64_t, 4>>(i1.template first<32>());
      const auto y = typecast_copy<std::array<uint64_t, 4>>(i2.template first<32>());

      x[0] ^= y[0];
      x[1] ^= y[1];
      x[2] ^= y[2];
      x[3] ^= y[3];

      typecast_copy(o.template first<32>(), x);
   }

   for(size_t off = 0; off != o.size_bytes(); ++off) {
      o[off] = i1[off] ^ i2[off];
   }
}

/**
* XOR arrays. Postcondition out[i] = in[i] ^ out[i] forall i = 0...length
* @param out the input/output buffer
* @param in the read-only input buffer
* @param length the length of the buffers
*/
inline void xor_buf(uint8_t out[], const uint8_t in[], size_t length) {
   // simply assumes that *out and *in point to "length" allocated bytes at least
   xor_buf(std::span{out, length}, std::span{in, length});
}

/**
* XOR arrays. Postcondition out[i] = in[i] ^ in2[i] forall i = 0...length
* @param out the output buffer
* @param in the first input buffer
* @param in2 the second input buffer
* @param length the length of the three buffers
*/
inline void xor_buf(uint8_t out[], const uint8_t in[], const uint8_t in2[], size_t length) {
   // simply assumes that *out, *in, and *in2 point to "length" allocated bytes at least
   xor_buf(std::span{out, length}, std::span{in, length}, std::span{in2, length});
}

/**
* XOR the first n bytes of in into out
* @param out the buffer to XOR into, must hold at least n bytes
* @param in the buffer to read from, must hold at least n bytes
* @param n the number of bytes to XOR
*/
// TODO: deprecate and replace, use .subspan()
inline void xor_buf(std::span<uint8_t> out, std::span<const uint8_t> in, size_t n) {
   BOTAN_ARG_CHECK(out.size() >= n, "output span is too small");
   BOTAN_ARG_CHECK(in.size() >= n, "input span is too small");
   xor_buf(out.first(n), in.first(n));
}

/**
* XOR n bytes into the front of a vector
* @param out the vector to XOR into, must hold at least n bytes
* @param in the bytes to read from, must point to at least n bytes
* @param n the number of bytes to XOR
*/
// TODO: deprecate and replace, use .subspan()
template <typename Alloc>
void xor_buf(std::vector<uint8_t, Alloc>& out, const uint8_t* in, size_t n) {
   BOTAN_ARG_CHECK(out.size() >= n, "output vector is too small");
   // simply assumes that *in points to "n" allocated bytes at least
   xor_buf(std::span{out}.first(n), std::span{in, n});
}

/**
* Set the front of a vector to the XOR of two inputs
* @param out the vector to write into, must hold at least n bytes
* @param in the first input, must point to at least n bytes
* @param in2 the second input, must hold at least n bytes
* @param n the number of bytes to process
*/
// TODO: deprecate and replace
template <typename Alloc, typename Alloc2>
void xor_buf(std::vector<uint8_t, Alloc>& out, const uint8_t* in, const std::vector<uint8_t, Alloc2>& in2, size_t n) {
   BOTAN_ARG_CHECK(out.size() >= n, "output vector is too small");
   BOTAN_ARG_CHECK(in2.size() >= n, "input vector is too small");
   // simply assumes that *in points to "n" allocated bytes at least
   xor_buf(std::span{out}.first(n), std::span{in, n}, std::span{in2}.first(n));
}

/**
* XOR a vector into another, growing the destination if it is shorter
* @param out the vector to XOR into
* @param in the vector to read from
* @return reference to out
*/
template <typename Alloc, typename Alloc2>
std::vector<uint8_t, Alloc>& operator^=(std::vector<uint8_t, Alloc>& out, const std::vector<uint8_t, Alloc2>& in) {
   if(out.size() < in.size()) {
      out.resize(in.size());
   }

   xor_buf(std::span{out}.first(in.size()), in);
   return out;
}

}  // namespace Botan

#endif
#ifndef BOTAN_UTIL_MUTEX_H_
#define BOTAN_UTIL_MUTEX_H_


#if defined(BOTAN_TARGET_OS_HAS_THREADS)
   #include <mutex>
#endif

namespace Botan {

#if defined(BOTAN_TARGET_OS_HAS_THREADS)

/// The mutex type used by the library
using mutex_type = std::mutex;

/// The recursive mutex type used by the library
using recursive_mutex_type = std::recursive_mutex;

template <typename T>
using lock_guard_type = std::scoped_lock<T>;

#else

// No threads

class noop_mutex final {
   public:
      void lock() {}

      void unlock() {}
};

using mutex_type = noop_mutex;
using recursive_mutex_type = noop_mutex;

template <typename Mutex>
class lock_guard final {
   public:
      explicit lock_guard(Mutex& m) : m_mutex(m) { m_mutex.lock(); }

      ~lock_guard() { m_mutex.unlock(); }

      lock_guard(const lock_guard& other) = delete;
      lock_guard& operator=(const lock_guard& other) = delete;

   private:
      Mutex& m_mutex;
};

template <typename T>
using lock_guard_type = lock_guard<T>;

#endif

}  // namespace Botan

#endif
#ifndef BOTAN_OIDS_H_
#define BOTAN_OIDS_H_


BOTAN_DEPRECATED_HEADER("oids.h")

namespace Botan::OIDS {

/**
* Register an OID to string mapping.
* @param oid the oid to register
* @param name the name to be associated with the oid
*/
BOTAN_DEPRECATED("Use OID::register_oid") inline void add_oid(const OID& oid, std::string_view name) {
   OID::register_oid(oid, name);
}

/**
* Register an OID to string mapping.
* @param oid the oid to register
* @param name the name to be associated with the oid
*/
BOTAN_DEPRECATED("Use OID::register_oid") BOTAN_UNSTABLE_API void add_oid2str(const OID& oid, std::string_view name);

/**
* Register a string to OID mapping.
* @param oid the oid to register
* @param name the name to be associated with the oid
*/
BOTAN_DEPRECATED("Use OID::register_oid") BOTAN_UNSTABLE_API void add_str2oid(const OID& oid, std::string_view name);

/**
* Register an OID to string mapping.
* @param oidstr the oid to register, as a dotted decimal string
* @param name the name to be associated with the oid
*/
BOTAN_DEPRECATED("Use OID::register_oid") inline void add_oidstr(const char* oidstr, const char* name) {
   OID::register_oid(OID(oidstr), name);
}

/**
* Resolve an OID
* @param oid the OID to look up
* @return name associated with this OID, or an empty string
*/
BOTAN_DEPRECATED("Use OID::registered_name") inline std::string oid2str_or_empty(const OID& oid) {
   return oid.registered_name().value_or("");
}

/**
* Find the OID to a name. The lookup will be performed in the
* general OID section of the configuration.
* @param name the name to resolve
* @return OID associated with the specified name
*/
BOTAN_DEPRECATED("Use OID::from_name") inline OID str2oid_or_empty(std::string_view name) {
   return OID::from_name(name).value_or(OID());
}

/**
* Resolve an OID
* @param oid the OID to look up
* @return name associated with this OID
* @throws Lookup_Error if the OID is not registered
*/
BOTAN_DEPRECATED("Use OID::registered_name") inline std::string oid2str_or_throw(const OID& oid) {
   if(const auto name = oid.registered_name()) {
      return *name;
   } else {
      throw Lookup_Error("No name associated with OID " + oid.to_string());
   }
}

/**
* Resolve an OID
* @param oid the OID to look up
* @return name associated with this OID, or an empty string
*/
BOTAN_DEPRECATED("Use OID::registered_name") inline std::string lookup(const OID& oid) {
   return oid.human_name_or_empty();
}

/**
* Find the OID associated with a name
* @param name the name to resolve
* @return OID associated with the specified name, or an empty OID
*/
BOTAN_DEPRECATED("Use OID::from_name") inline OID lookup(std::string_view name) {
   return OID::from_name(name).value_or(OID());
}

}  // namespace Botan::OIDS

#endif
#ifndef BOTAN_PSS_PARAMS_H_
#define BOTAN_PSS_PARAMS_H_


namespace Botan {

/**
* PSS parameters type
*
* Handles encoding/decoding of RSASSA-PSS-params from RFC 3447
*
* Only MGF1 is supported, and the trailer field must 1 (ie the variant
* from IEEE 1363a using a hash identifier is not supported)
*/
class BOTAN_PUBLIC_API(3, 7) PSS_Params final : public ASN1_Object {
   public:
      /**
      * Note that the only valid strings you can pass to this function
      * are values returned by SignaturePaddingScheme::name() and
      * these may change in a minor release.
      */
      static PSS_Params from_padding_name(std::string_view padding_name);

      /**
      * Note that the only valid strings you can pass to this function
      * are values returned by SignaturePaddingScheme::name() and
      * these may change in a minor release.
      */
      BOTAN_DEPRECATED("Use PSS_Params::from_padding_name")
      static PSS_Params from_emsa_name(std::string_view padding_name) {
         return PSS_Params::from_padding_name(padding_name);
      }

      /**
      * Create PSS parameters using MGF1 with the same hash as the message hash
      *
      * @param hash_fn the name of the hash function to use
      * @param salt_len the salt length in bytes
      */
      PSS_Params(std::string_view hash_fn, size_t salt_len);

      /**
      * Decode an encoded RSASSA-PSS-params
      */
      BOTAN_FUTURE_EXPLICIT PSS_Params(std::span<const uint8_t> der);

      /**
      * Return the AlgorithmIdentifier of the hash used to hash the message
      */
      const AlgorithmIdentifier& hash_algid() const { return m_hash; }

      /**
      * Return the AlgorithmIdentifier of the mask generation function
      */
      const AlgorithmIdentifier& mgf_algid() const { return m_mgf; }

      /**
      * Return the AlgorithmIdentifier of the hash used within the mask generation function
      */
      const AlgorithmIdentifier& mgf_hash_algid() const { return m_mgf_hash; }

      /**
      * Return the salt length in bytes
      */
      size_t salt_length() const { return m_salt_len; }

      /**
      * Return the trailer field; only a value of 1 is supported
      */
      size_t trailer_field() const { return m_trailer_field; }

      /**
      * Return the name of the hash used to hash the message
      */
      std::string hash_function() const { return hash_algid().oid().to_formatted_string(); }

      /**
      * Return the name of the mask generation function; only MGF1 is supported
      */
      std::string mgf_function() const { return mgf_algid().oid().to_formatted_string(); }

      /**
      * Return the DER encoding of these RSASSA-PSS-params
      */
      std::vector<uint8_t> serialize() const;

      void encode_into(DER_Encoder& to) const override;

   private:
      // We don't currently support uninitialized PSS_Params
      void decode_from(BER_Decoder& from) override;

      AlgorithmIdentifier m_hash;
      AlgorithmIdentifier m_mgf;
      AlgorithmIdentifier m_mgf_hash;
      size_t m_salt_len;
      size_t m_trailer_field;
};

}  // namespace Botan

#endif
#ifndef BOTAN_RANDOM_NUMBER_GENERATOR_H_
#define BOTAN_RANDOM_NUMBER_GENERATOR_H_



/*
* We only include <chrono> in downstream applications to avoid
* breaking semver wrt RandomNumberGenerator::reseed. Within the
* library we avoid it because it slows down compilation significantly.
*
* TODO(Botan4): remove this entirely
*/
#if !defined(BOTAN_IS_BEING_BUILT)
   #include <chrono>
#endif

namespace Botan {

class Entropy_Sources;

/**
* An interface to a cryptographic random number generator
*/
class BOTAN_PUBLIC_API(2, 0) RandomNumberGenerator {
   public:
      /**
      * Userspace RNGs like HMAC_DRBG will reseed after a specified number
      * of outputs are generated. Set to zero to disable automatic reseeding.
      */
      static constexpr size_t DefaultReseedInterval = 1024;

      /**
      * Number of entropy bits polled for reseeding userspace RNGs like HMAC_DRBG
      */
      static constexpr size_t DefaultPollBits = 256;

      virtual ~RandomNumberGenerator() = default;

      /**
      * Default constructor
      */
      RandomNumberGenerator() = default;

      /*
      * Never copy a RNG, create a new one
      */
      RandomNumberGenerator(const RandomNumberGenerator& rng) = delete;
      RandomNumberGenerator& operator=(const RandomNumberGenerator& rng) = delete;

      /**
      * Move constructor
      */
      RandomNumberGenerator(RandomNumberGenerator&& rng) = default;

      /**
      * Move assignment
      * @return reference to this
      */
      RandomNumberGenerator& operator=(RandomNumberGenerator&& rng) = default;

      /**
      * Randomize a byte array.
      *
      * May block shortly if e.g. the RNG is not yet initialized
      * or a retry because of insufficient entropy is needed.
      *
      * @param output the byte array to hold the random output.
      * @throws PRNG_Unseeded if the RNG fails because it has not enough entropy
      * @throws Exception if the RNG fails
      */
      void randomize(std::span<uint8_t> output) { this->fill_bytes_with_input(output, {}); }

      /**
      * Randomize a byte array
      * @param output the byte array to hold the random output
      * @param length the number of bytes to generate
      */
      void randomize(uint8_t output[], size_t length) { this->randomize(std::span(output, length)); }

      /**
      * Returns false if it is known that this RNG object is not able to accept
      * externally provided inputs (via add_entropy, randomize_with_input, etc).
      * In this case, any such provided inputs are ignored.
      *
      * If this function returns true, then inputs may or may not be accepted.
      */
      virtual bool accepts_input() const = 0;

      /**
      * Provide seed material to the RNG.
      *
      * The caller asserts that the input is full entropy seed material. For a
      * stateful RNG such as HMAC_DRBG, an input of at least security_level()
      * bits marks the RNG as seeded.
      *
      * To mix in data of unknown quality (nonces, timestamps, values from a
      * peer's protocol message) without affecting the seeded state, instead
      * call randomize_with_input with an empty output buffer.
      *
      * A few RNG types do not accept any externally provided input,
      * in which case this function is a no-op.
      *
      * @param input a byte array containing the entropy to be added
      * @throws Exception may throw if the RNG accepts input, but adding the entropy failed.
      */
      void add_entropy(std::span<const uint8_t> input) { this->accept_seed_material(input); }

      /**
      * Provide seed material to the RNG, see add_entropy
      * @param input a byte array containing the entropy to be added
      * @param length the number of bytes in input
      */
      void add_entropy(const uint8_t input[], size_t length) { this->add_entropy(std::span(input, length)); }

      /**
      * Provide seed material to the RNG, see add_entropy
      */
      template <typename T>
         requires std::is_standard_layout_v<T> && std::is_trivial_v<T>
      void add_entropy_T(const T& t) {
         this->add_entropy(reinterpret_cast<const uint8_t*>(&t), sizeof(T));
      }

      /**
      * Incorporate additional input into the RNG state then produce output.
      *
      * Use this to further bind the outputs to your current
      * process/protocol state. For instance if generating a new key
      * for use in a session, include a session ID or other such
      * value. See NIST SP 800-90 A, B, C series for more ideas.
      *
      * The input is never credited as entropy: if the output buffer is
      * empty, the input is mixed into the state of a stateful RNG without
      * affecting whether it is considered seeded. Use add_entropy to
      * provide seed material.
      *
      * @param output buffer to hold the random output
      * @param input entropy buffer to incorporate
      * @throws PRNG_Unseeded if the RNG fails because it has not enough entropy
      * @throws Exception if the RNG fails
      * @throws Exception may throw if the RNG accepts input, but adding the entropy failed.
      */
      void randomize_with_input(std::span<uint8_t> output, std::span<const uint8_t> input) {
         this->fill_bytes_with_input(output, input);
      }

      /**
      * Randomize a byte array, first incorporating additional input
      * @param output the byte array to hold the random output
      * @param output_len the number of bytes to generate
      * @param input a byte array containing the entropy to be added
      * @param input_len the number of bytes in input
      */
      void randomize_with_input(uint8_t output[], size_t output_len, const uint8_t input[], size_t input_len) {
         this->randomize_with_input(std::span(output, output_len), std::span(input, input_len));
      }

      /**
      * This calls `randomize_with_input` using system specific values
      *
      * This first attempts to provide input to the underlying RNG from some system
      * specific source. The additional input consists of an 8 byte timestamp from the
      * local clock. The remainder of the 22 byte input is filled from the system RNG if
      * available, otherwise the current process ID is appended.
      *
      * For a stateful RNG that was already correctly seeded with sufficient
      * cryptographically secure material, using non-random but potentially unique data
      * as the extra input can help protect against problems with fork, VM state
      * rollback, or other cases where somehow an RNG state is duplicated. If both of
      * the duplicated RNG states later incorporate some input, even predictable input,
      * their outputs will diverge.
      *
      * @param output buffer to hold the random output
      * @throws PRNG_Unseeded if the RNG fails because it has not enough entropy
      * @throws Exception if the RNG fails
      * @throws Exception may throw if the RNG accepts input, but adding the entropy failed.
      */
      void randomize_with_ts_input(std::span<uint8_t> output);

      /**
      * Randomize a byte array, using timestamps as additional input
      * @param output the byte array to hold the random output
      * @param output_len the number of bytes to generate
      */
      void randomize_with_ts_input(uint8_t output[], size_t output_len) {
         this->randomize_with_ts_input(std::span(output, output_len));
      }

      /**
      * Return the name of this RNG type
      * @return the name of this RNG type
      */
      virtual std::string name() const = 0;

      /**
      * Clear all internally held values of this RNG
      * @post is_seeded() == false if the RNG has an internal state that can be cleared.
      */
      virtual void clear() = 0;

      /**
      * Check whether this RNG is seeded.
      * @return true if this RNG was already seeded, false otherwise.
      */
      virtual bool is_seeded() const = 0;

      /**
      * Poll provided sources for up to poll_bits bits of entropy.
      * Returns estimate of the number of bits collected.
      * Sets the seeded state to true if enough entropy was added.
      *
      * @throws Exception if RNG accepts input but reseeding failed.
      */
      size_t reseed_from(Entropy_Sources& srcs, size_t poll_bits = RandomNumberGenerator::DefaultPollBits) {
         return reseed_from_sources(srcs, poll_bits);
      }

      /**
      * Reseed by reading specified bits from the RNG
      *
      * Sets the seeded state to true if enough entropy was added.
      *
      * @throws Exception if RNG accepts input but reseeding failed.
      */
      void reseed_from(RandomNumberGenerator& rng, size_t poll_bits = RandomNumberGenerator::DefaultPollBits) {
         return reseed_from_rng(rng, poll_bits);
      }

      // Some utility functions built on the interface above:

      /**
      * Fill a given byte container with @p bytes random bytes
      *
      * @todo deprecate this overload (in favor of randomize())
      *
      * @param  v     the container to be filled with @p bytes random bytes
      * @throws Exception if RNG fails
      */
      void random_vec(std::span<uint8_t> v) { this->randomize(v); }

      /**
      * Resize a given byte container to @p bytes and fill it with random bytes
      *
      * @tparam T     the desired byte container type (e.g std::vector<uint8_t>)
      * @param  v     the container to be filled with @p bytes random bytes
      * @param  bytes number of random bytes to initialize the container with
      * @throws Exception if RNG or memory allocation fails
      */
      template <concepts::resizable_byte_buffer T>
      void random_vec(T& v, size_t bytes) {
         v.resize(bytes);
         random_vec(v);
      }

      /**
      * Create some byte container type and fill it with some random @p bytes.
      *
      * @tparam T     the desired byte container type (e.g std::vector<uint8_t>)
      * @param  bytes number of random bytes to initialize the container with
      * @return       a container of type T with @p bytes random bytes
      * @throws Exception if RNG or memory allocation fails
      */
      template <concepts::resizable_byte_buffer T = secure_vector<uint8_t>>
         requires std::default_initializable<T>
      T random_vec(size_t bytes) {
         T result;
         random_vec(result, bytes);
         return result;
      }

      /**
       * Create a std::array of @p bytes random bytes
       */
      template <size_t bytes>
      std::array<uint8_t, bytes> random_array() {
         std::array<uint8_t, bytes> result{};
         random_vec(result);
         return result;
      }

      /**
      * Return a random byte
      * @return random byte
      * @throws PRNG_Unseeded if the RNG fails because it has not enough entropy
      * @throws Exception if the RNG fails
      */
      uint8_t next_byte() {
         uint8_t b = 0;
         this->fill_bytes_with_input(std::span(&b, 1), {});
         return b;
      }

      /**
      * Generate a single random byte which is not zero
      * @return a random byte that is greater than zero
      * @throws PRNG_Unseeded if the RNG fails because it has not enough entropy
      * @throws Exception if the RNG fails
      */
      uint8_t next_nonzero_byte() {
         uint8_t b = this->next_byte();
         while(b == 0) {
            b = this->next_byte();
         }
         return b;
      }

      /**
      * Reseed by reading specified bits from the RNG
      *
      * Sets the seeded state to true if enough entropy was added.
      *
      * @throws Exception if RNG accepts input but reseeding failed.
      */
      virtual void reseed_from_rng(RandomNumberGenerator& rng,
                                   size_t poll_bits = RandomNumberGenerator::DefaultPollBits);

#if !defined(BOTAN_IS_BEING_BUILT)
      /**
      * Default poll timeout
      */
      static constexpr auto DefaultPollTimeout = std::chrono::milliseconds(50);

      /**
       * Poll provided sources for up to poll_bits bits of entropy.
       * Returns estimate of the number of bits collected.
       *
       * Sets the seeded state to true if enough entropy was added.
       *
       * TODO(Botan4) remove this function
       */
      BOTAN_DEPRECATED("Use reseed_from_sources")
      inline size_t reseed(Entropy_Sources& srcs,
                           size_t poll_bits = RandomNumberGenerator::DefaultPollBits,
                           std::chrono::milliseconds /*unused_timeout*/ = DefaultPollTimeout) {
         return reseed_from(srcs, poll_bits);
      }
#endif

   protected:
      /**
      * Poll provided sources for up to poll_bits bits of entropy.
      * Returns estimate of the number of bits collected.
      * Sets the seeded state to true if enough entropy was added.
      *
      * @throws Exception if RNG accepts input but reseeding failed.
      */
      virtual size_t reseed_from_sources(Entropy_Sources& srcs,
                                         size_t poll_bits = RandomNumberGenerator::DefaultPollBits);

      /**
      * Consume seed material provided via add_entropy
      *
      * This is the only path through which application provided input may
      * mark an RNG as seeded. The default implementation forwards the input
      * to fill_bytes_with_input with an empty output buffer, which is
      * appropriate for RNGs which do not track a seeded state. RNGs which do
      * track a seeded state must override this function.
      */
      virtual void accept_seed_material(std::span<const uint8_t> input);

      /**
      * Generic interface to provide entropy to a concrete implementation and to
      * fill a given buffer with random output. Both @p output and @p input may
      * be empty and should be ignored in that case. If both buffers are
      * non-empty implementations should typically first apply the @p input data
      * and then generate random data into @p output.
      *
      * This method must be implemented by all RandomNumberGenerator sub-classes.
      *
      * @param output  Byte buffer to write random bytes into. Implementations
      *                should not read from this buffer.
      * @param input   Byte buffer that may contain bytes to be incorporated in
      *                the RNG's internal state. Implementations may choose to
      *                ignore the bytes in this buffer.
      */
      virtual void fill_bytes_with_input(std::span<uint8_t> output, std::span<const uint8_t> input) = 0;
};

/**
* Convenience typedef
*/
typedef RandomNumberGenerator RNG;

/**
* Hardware_RNG exists to tag hardware RNG types (PKCS11_RNG, TPM_RNG, Processor_RNG)
*/
class BOTAN_PUBLIC_API(2, 0) Hardware_RNG : public RandomNumberGenerator {
   public:
      /**
      * No-op clear implementation - no way to clear state of a hardware RNG
      */
      void clear() final {}
};

/**
* Null/stub RNG - fails if you try to use it for anything
* This is not generally useful except for in certain tests
*/
class BOTAN_PUBLIC_API(2, 0) Null_RNG final : public RandomNumberGenerator {
   public:
      /**
      * Test whether this RNG has been seeded
      * @return true if this RNG is seeded and ready for use
      */
      bool is_seeded() const override { return false; }

      /**
      * Test whether this RNG accepts externally provided input
      * @return false if this RNG is known to ignore provided inputs
      */
      bool accepts_input() const override { return false; }

      /**
      * Clear all internally held values of this RNG
      */
      void clear() override {}

      /**
      * Return the name of this RNG type
      * @return the name of this RNG type
      */
      std::string name() const override { return "Null_RNG"; }

   private:
      void fill_bytes_with_input(std::span<uint8_t> output, std::span<const uint8_t> /* ignored */) override;
};

}  // namespace Botan

#endif
#ifndef BOTAN_STRONG_TYPE_H_
#define BOTAN_STRONG_TYPE_H_


namespace Botan {

namespace concepts {

template <typename T>
concept streamable = requires(std::ostream& os, T a) { os << a; };
template <typename T, typename Capability>
concept strong_type_with_capability = T::template has_capability<Capability>();

}  // namespace concepts

/**
 * Added as an additional "capability tag" to enable arithmetic operators with
 * plain numbers for Strong<> types that wrap a number.
 */
struct EnableArithmeticWithPlainNumber {};

namespace detail {

/**
 * Checks whether the @p CapabilityT is included in the @p Tags type pack.
 */
template <typename CapabilityT, typename... Tags>
constexpr bool has_capability = (std::is_same_v<CapabilityT, Tags> || ...);

/**
 * Storage for the wrapped value of a strong type, and access to it via get()
 */
template <typename T>
class Strong_Base {
   private:
      T m_value;

   public:
      /// The type wrapped by this strong type
      using wrapped_type = T;

   public:
      /// Default constructor, value initializes the wrapped value
      Strong_Base() = default;

      /// Copy constructor
      Strong_Base(const Strong_Base&) = default;

      /// Move constructor
      Strong_Base(Strong_Base&&) noexcept = default;

      /// Copy assignment
      /// @return reference to this
      Strong_Base& operator=(const Strong_Base&) = default;

      /// Move assignment
      /// @return reference to this
      Strong_Base& operator=(Strong_Base&&) noexcept = default;

      ~Strong_Base() = default;

      /// Wrap the given value
      /// @param v the value to wrap
      constexpr explicit Strong_Base(T v) : m_value(std::move(v)) {}

      /// Access the wrapped value
      /// @return reference to the wrapped value
      constexpr T& get() & { return m_value; }

      /// Access the wrapped value
      /// @return const reference to the wrapped value
      constexpr const T& get() const& { return m_value; }

      /// Access the wrapped value
      /// @return rvalue reference to the wrapped value
      constexpr T&& get() && { return std::move(m_value); }

      /// Access the wrapped value
      /// @return const rvalue reference to the wrapped value
      constexpr const T&& get() const&& { return std::move(m_value); }
};

/**
 * Adds functionality to Strong_Base depending on the wrapped type
 *
 * The primary template adds nothing; the specializations below expose
 * container and contiguous container operations where applicable.
 */
template <typename T>
class Strong_Adapter : public Strong_Base<T> {
   public:
      using Strong_Base<T>::Strong_Base;
};

template <std::integral T>
class Strong_Adapter<T> : public Strong_Base<T> {
   public:
      using Strong_Base<T>::Strong_Base;
};

/**
 * Forwards the container interface of the wrapped type
 */
template <concepts::container T>
class Container_Strong_Adapter_Base : public Strong_Base<T> {
   public:
      /// The element type of the wrapped container
      using value_type = typename T::value_type;

      /// The size type of the wrapped container
      using size_type = typename T::size_type;

      /// The iterator type of the wrapped container
      using iterator = typename T::iterator;

      /// The const iterator type of the wrapped container
      using const_iterator = typename T::const_iterator;

   public:
      using Strong_Base<T>::Strong_Base;

      /// Create a container holding the given number of default constructed elements
      /// @param size the number of elements
      explicit Container_Strong_Adapter_Base(size_t size)
         requires(concepts::resizable_container<T>)
            : Container_Strong_Adapter_Base(T(size)) {}

      /// Create a container from the elements of an iterator range
      /// @param begin start of the range
      /// @param end one past the end of the range
      template <typename InputIt>
      Container_Strong_Adapter_Base(InputIt begin, InputIt end) : Container_Strong_Adapter_Base(T(begin, end)) {}

   public:
      /// Iterate the wrapped container
      /// @return an iterator to the first element
      decltype(auto) begin() noexcept(noexcept(this->get().begin())) { return this->get().begin(); }

      /// Iterate the wrapped container
      /// @return a const iterator to the first element
      decltype(auto) begin() const noexcept(noexcept(this->get().begin())) { return this->get().begin(); }

      /// Iterate the wrapped container
      /// @return an iterator one past the last element
      decltype(auto) end() noexcept(noexcept(this->get().end())) { return this->get().end(); }

      /// Iterate the wrapped container
      /// @return a const iterator one past the last element
      decltype(auto) end() const noexcept(noexcept(this->get().end())) { return this->get().end(); }

      /// Iterate the wrapped container
      /// @return a const iterator to the first element
      decltype(auto) cbegin() noexcept(noexcept(this->get().cbegin())) { return this->get().cbegin(); }

      /// Iterate the wrapped container
      /// @return a const iterator to the first element
      decltype(auto) cbegin() const noexcept(noexcept(this->get().cbegin())) { return this->get().cbegin(); }

      /// Iterate the wrapped container
      /// @return a const iterator one past the last element
      decltype(auto) cend() noexcept(noexcept(this->get().cend())) { return this->get().cend(); }

      /// Iterate the wrapped container
      /// @return a const iterator one past the last element
      decltype(auto) cend() const noexcept(noexcept(this->get().cend())) { return this->get().cend(); }

      /// Query the size of the wrapped container
      /// @return the number of elements
      size_type size() const noexcept(noexcept(this->get().size())) { return this->get().size(); }

      /// Query whether the wrapped container is empty
      /// @return true if the container holds no elements
      bool empty() const noexcept(noexcept(this->get().empty()))
         requires(concepts::has_empty<T>)
      {
         return this->get().empty();
      }

      /// Change the number of elements held
      /// @param size the new number of elements
      void resize(size_type size) noexcept(noexcept(this->get().resize(size)))
         requires(concepts::resizable_container<T>)
      {
         this->get().resize(size);
      }

      /// Preallocate storage for the given number of elements
      /// @param size the number of elements to reserve capacity for
      void reserve(size_type size) noexcept(noexcept(this->get().reserve(size)))
         requires(concepts::reservable_container<T>)
      {
         this->get().reserve(size);
      }

      /// Element access
      /// @param i the index of the element
      /// @return const reference to the element at index i
      template <typename U>
      decltype(auto) operator[](U&& i) const noexcept(noexcept(this->get().operator[](i))) {
         return this->get()[std::forward<U>(i)];
      }

      /// Element access
      /// @param i the index of the element
      /// @return reference to the element at index i
      template <typename U>
      decltype(auto) operator[](U&& i) noexcept(noexcept(this->get().operator[](i))) {
         return this->get()[std::forward<U>(i)];
      }
};

template <concepts::container T>
class Strong_Adapter<T> : public Container_Strong_Adapter_Base<T> {
   public:
      using Container_Strong_Adapter_Base<T>::Container_Strong_Adapter_Base;
};

template <concepts::contiguous_container T>
class Strong_Adapter<T> : public Container_Strong_Adapter_Base<T> {
   public:
      using pointer = typename T::pointer;
      using const_pointer = typename T::const_pointer;

   public:
      using Container_Strong_Adapter_Base<T>::Container_Strong_Adapter_Base;

      explicit Strong_Adapter(std::span<const typename Container_Strong_Adapter_Base<T>::value_type> span) :
            Strong_Adapter(T(span.begin(), span.end())) {}

      // Disambiguates the usage of string literals, otherwise:
      // Strong_Adapter(std::span<>) and Strong_Adapter(const char*)
      // would be ambiguous.
      explicit Strong_Adapter(const char* str)
         requires(std::same_as<T, std::string>)
            : Strong_Adapter(std::string(str)) {}

   public:
      decltype(auto) data() noexcept(noexcept(this->get().data())) { return this->get().data(); }

      decltype(auto) data() const noexcept(noexcept(this->get().data())) { return this->get().data(); }
};

}  // namespace detail

/**
 * Strong types can be used as wrappers around common types to provide
 * compile time semantics. They usually contribute to more maintainable and
 * less error-prone code especially when dealing with function parameters.
 *
 * Internally, this provides adapters so that the wrapping strong type behaves
 * as much as the underlying type as possible and desirable.
 *
 * This implementation was inspired by:
 *   https://stackoverflow.com/a/69030899
 */
template <typename T, typename TagTypeT, typename... Capabilities>
class Strong final : public detail::Strong_Adapter<T> {
   public:
      using detail::Strong_Adapter<T>::Strong_Adapter;

      /**
      * Check whether this strong type was declared with the given capability tag
      * @return true if CapabilityT is one of this type's Capabilities
      */
      template <typename CapabilityT>
      constexpr static bool has_capability() {
         return (std::is_same_v<CapabilityT, Capabilities> || ...);
      }

   private:
      using Tag = TagTypeT;
};

/**
 * Write the wrapped value to an output stream
 * @param os the output stream
 * @param v the strong type to write
 * @return reference to the output stream
 */
template <typename T, typename... Tags>
   requires(concepts::streamable<T>)
decltype(auto) operator<<(std::ostream& os, const Strong<T, Tags...>& v) {
   return os << v.get();
}

/**
 * Compare for equality
 * @param lhs the first operand (strong type)
 * @param rhs the second operand (strong type)
 * @return true if lhs and rhs are equal
 */
template <typename T, typename... Tags>
   requires(std::equality_comparable<T>)
bool operator==(const Strong<T, Tags...>& lhs, const Strong<T, Tags...>& rhs) {
   return lhs.get() == rhs.get();
}

/**
 * Three-way comparison
 * @param lhs the first operand (strong type)
 * @param rhs the second operand (strong type)
 * @return the ordering of lhs relative to rhs
 */
template <typename T, typename... Tags>
   requires(std::three_way_comparable<T>)
auto operator<=>(const Strong<T, Tags...>& lhs, const Strong<T, Tags...>& rhs) {
   return lhs.get() <=> rhs.get();
}

/**
 * Three-way comparison
 * @param a the first operand (plain number)
 * @param b the second operand (strong type)
 * @return the ordering of a relative to b
 */
template <std::integral T1, std::integral T2, typename... Tags>
auto operator<=>(T1 a, Strong<T2, Tags...> b) {
   return a <=> b.get();
}

/**
 * Three-way comparison
 * @param a the first operand (strong type)
 * @param b the second operand (plain number)
 * @return the ordering of a relative to b
 */
template <std::integral T1, std::integral T2, typename... Tags>
auto operator<=>(Strong<T1, Tags...> a, T2 b) {
   return a.get() <=> b;
}

/**
 * Compare for equality
 * @param a the first operand (plain number)
 * @param b the second operand (strong type)
 * @return true if a and b are equal
 */
template <std::integral T1, std::integral T2, typename... Tags>
auto operator==(T1 a, Strong<T2, Tags...> b) {
   return a == b.get();
}

/**
 * Compare for equality
 * @param a the first operand (strong type)
 * @param b the second operand (plain number)
 * @return true if a and b are equal
 */
template <std::integral T1, std::integral T2, typename... Tags>
auto operator==(Strong<T1, Tags...> a, T2 b) {
   return a.get() == b;
}

/**
 * Add the wrapped values
 * @param a the left hand operand (plain number)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator+(T1 a, Strong<T2, Tags...> b) {
   return Strong<T2, Tags...>(a + b.get());
}

/**
 * Add the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (plain number)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator+(Strong<T1, Tags...> a, T2 b) {
   return Strong<T1, Tags...>(a.get() + b);
}

/**
 * Add the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T, typename... Tags>
constexpr decltype(auto) operator+(Strong<T, Tags...> a, Strong<T, Tags...> b) {
   return Strong<T, Tags...>(a.get() + b.get());
}

/**
 * Subtract the wrapped values
 * @param a the left hand operand (plain number)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator-(T1 a, Strong<T2, Tags...> b) {
   return Strong<T2, Tags...>(a - b.get());
}

/**
 * Subtract the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (plain number)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator-(Strong<T1, Tags...> a, T2 b) {
   return Strong<T1, Tags...>(a.get() - b);
}

/**
 * Subtract the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T, typename... Tags>
constexpr decltype(auto) operator-(Strong<T, Tags...> a, Strong<T, Tags...> b) {
   return Strong<T, Tags...>(a.get() - b.get());
}

/**
 * Multiply the wrapped values
 * @param a the left hand operand (plain number)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator*(T1 a, Strong<T2, Tags...> b) {
   return Strong<T2, Tags...>(a * b.get());
}

/**
 * Multiply the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (plain number)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator*(Strong<T1, Tags...> a, T2 b) {
   return Strong<T1, Tags...>(a.get() * b);
}

/**
 * Multiply the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T, typename... Tags>
constexpr decltype(auto) operator*(Strong<T, Tags...> a, Strong<T, Tags...> b) {
   return Strong<T, Tags...>(a.get() * b.get());
}

/**
 * Divide the wrapped values
 * @param a the left hand operand (plain number)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator/(T1 a, Strong<T2, Tags...> b) {
   return Strong<T2, Tags...>(a / b.get());
}

/**
 * Divide the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (plain number)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator/(Strong<T1, Tags...> a, T2 b) {
   return Strong<T1, Tags...>(a.get() / b);
}

/**
 * Divide the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T, typename... Tags>
constexpr decltype(auto) operator/(Strong<T, Tags...> a, Strong<T, Tags...> b) {
   return Strong<T, Tags...>(a.get() / b.get());
}

/**
 * Bitwise XOR of the wrapped values
 * @param a the left hand operand (plain number)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator^(T1 a, Strong<T2, Tags...> b) {
   return Strong<T2, Tags...>(a ^ b.get());
}

/**
 * Bitwise XOR of the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (plain number)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator^(Strong<T1, Tags...> a, T2 b) {
   return Strong<T1, Tags...>(a.get() ^ b);
}

/**
 * Bitwise XOR of the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T, typename... Tags>
constexpr decltype(auto) operator^(Strong<T, Tags...> a, Strong<T, Tags...> b) {
   return Strong<T, Tags...>(a.get() ^ b.get());
}

/**
 * Bitwise AND of the wrapped values
 * @param a the left hand operand (plain number)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator&(T1 a, Strong<T2, Tags...> b) {
   return Strong<T2, Tags...>(a & b.get());
}

/**
 * Bitwise AND of the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (plain number)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator&(Strong<T1, Tags...> a, T2 b) {
   return Strong<T1, Tags...>(a.get() & b);
}

/**
 * Bitwise AND of the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T, typename... Tags>
constexpr decltype(auto) operator&(Strong<T, Tags...> a, Strong<T, Tags...> b) {
   return Strong<T, Tags...>(a.get() & b.get());
}

/**
 * Bitwise OR of the wrapped values
 * @param a the left hand operand (plain number)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator|(T1 a, Strong<T2, Tags...> b) {
   return Strong<T2, Tags...>(a | b.get());
}

/**
 * Bitwise OR of the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (plain number)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator|(Strong<T1, Tags...> a, T2 b) {
   return Strong<T1, Tags...>(a.get() | b);
}

/**
 * Bitwise OR of the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T, typename... Tags>
constexpr decltype(auto) operator|(Strong<T, Tags...> a, Strong<T, Tags...> b) {
   return Strong<T, Tags...>(a.get() | b.get());
}

/**
 * Right shift the wrapped values
 * @param a the left hand operand (plain number)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator>>(T1 a, Strong<T2, Tags...> b) {
   return Strong<T2, Tags...>(a >> b.get());
}

/**
 * Right shift the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (plain number)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator>>(Strong<T1, Tags...> a, T2 b) {
   return Strong<T1, Tags...>(a.get() >> b);
}

/**
 * Right shift the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T, typename... Tags>
constexpr decltype(auto) operator>>(Strong<T, Tags...> a, Strong<T, Tags...> b) {
   return Strong<T, Tags...>(a.get() >> b.get());
}

/**
 * Left shift the wrapped values
 * @param a the left hand operand (plain number)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator<<(T1 a, Strong<T2, Tags...> b) {
   return Strong<T2, Tags...>(a << b.get());
}

/**
 * Left shift the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (plain number)
 * @return the result, wrapped in the strong type
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr decltype(auto) operator<<(Strong<T1, Tags...> a, T2 b) {
   return Strong<T1, Tags...>(a.get() << b);
}

/**
 * Left shift the wrapped values
 * @param a the left hand operand (strong type)
 * @param b the right hand operand (strong type)
 * @return the result, wrapped in the strong type
 */
template <std::integral T, typename... Tags>
constexpr decltype(auto) operator<<(Strong<T, Tags...> a, Strong<T, Tags...> b) {
   return Strong<T, Tags...>(a.get() << b.get());
}

/**
 * Add to the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (plain number)
 * @return reference to a
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr auto operator+=(Strong<T1, Tags...>& a, T2 b) {
   a.get() += b;
   return a;
}

/**
 * Add to the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (strong type)
 * @return reference to a
 */
template <std::integral T, typename... Tags>
constexpr auto operator+=(Strong<T, Tags...>& a, Strong<T, Tags...> b) {
   a.get() += b.get();
   return a;
}

/**
 * Subtract from the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (plain number)
 * @return reference to a
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr auto operator-=(Strong<T1, Tags...>& a, T2 b) {
   a.get() -= b;
   return a;
}

/**
 * Subtract from the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (strong type)
 * @return reference to a
 */
template <std::integral T, typename... Tags>
constexpr auto operator-=(Strong<T, Tags...>& a, Strong<T, Tags...> b) {
   a.get() -= b.get();
   return a;
}

/**
 * Multiply in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (plain number)
 * @return reference to a
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr auto operator*=(Strong<T1, Tags...>& a, T2 b) {
   a.get() *= b;
   return a;
}

/**
 * Multiply in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (strong type)
 * @return reference to a
 */
template <std::integral T, typename... Tags>
constexpr auto operator*=(Strong<T, Tags...>& a, Strong<T, Tags...> b) {
   a.get() *= b.get();
   return a;
}

/**
 * Divide in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (plain number)
 * @return reference to a
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr auto operator/=(Strong<T1, Tags...>& a, T2 b) {
   a.get() /= b;
   return a;
}

/**
 * Divide in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (strong type)
 * @return reference to a
 */
template <std::integral T, typename... Tags>
constexpr auto operator/=(Strong<T, Tags...>& a, Strong<T, Tags...> b) {
   a.get() /= b.get();
   return a;
}

/**
 * Bitwise XOR in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (plain number)
 * @return reference to a
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr auto operator^=(Strong<T1, Tags...>& a, T2 b) {
   a.get() ^= b;
   return a;
}

/**
 * Bitwise XOR in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (strong type)
 * @return reference to a
 */
template <std::integral T, typename... Tags>
constexpr auto operator^=(Strong<T, Tags...>& a, Strong<T, Tags...> b) {
   a.get() ^= b.get();
   return a;
}

/**
 * Bitwise AND in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (plain number)
 * @return reference to a
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr auto operator&=(Strong<T1, Tags...>& a, T2 b) {
   a.get() &= b;
   return a;
}

/**
 * Bitwise AND in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (strong type)
 * @return reference to a
 */
template <std::integral T, typename... Tags>
constexpr auto operator&=(Strong<T, Tags...>& a, Strong<T, Tags...> b) {
   a.get() &= b.get();
   return a;
}

/**
 * Bitwise OR in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (plain number)
 * @return reference to a
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr auto operator|=(Strong<T1, Tags...>& a, T2 b) {
   a.get() |= b;
   return a;
}

/**
 * Bitwise OR in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (strong type)
 * @return reference to a
 */
template <std::integral T, typename... Tags>
constexpr auto operator|=(Strong<T, Tags...>& a, Strong<T, Tags...> b) {
   a.get() |= b.get();
   return a;
}

/**
 * Right shift in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (plain number)
 * @return reference to a
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr auto operator>>=(Strong<T1, Tags...>& a, T2 b) {
   a.get() >>= b;
   return a;
}

/**
 * Right shift in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (strong type)
 * @return reference to a
 */
template <std::integral T, typename... Tags>
constexpr auto operator>>=(Strong<T, Tags...>& a, Strong<T, Tags...> b) {
   a.get() >>= b.get();
   return a;
}

/**
 * Left shift in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (plain number)
 * @return reference to a
 */
template <std::integral T1, std::integral T2, typename... Tags>
   requires(detail::has_capability<EnableArithmeticWithPlainNumber, Tags...>)
constexpr auto operator<<=(Strong<T1, Tags...>& a, T2 b) {
   a.get() <<= b;
   return a;
}

/**
 * Left shift in place the wrapped value
 * @param a the strong type to modify
 * @param b the right hand operand (strong type)
 * @return reference to a
 */
template <std::integral T, typename... Tags>
constexpr auto operator<<=(Strong<T, Tags...>& a, Strong<T, Tags...> b) {
   a.get() <<= b.get();
   return a;
}

/**
 * Increment the wrapped value (postfix)
 * @param a the strong type to modify
 * @return the value before the operation
 */
template <std::integral T, typename... Tags>
constexpr auto operator++(Strong<T, Tags...>& a, int) {
   auto tmp = a;
   ++a.get();
   return tmp;
}

/**
 * Increment the wrapped value (prefix)
 * @param a the strong type to modify
 * @return the value after the operation
 */
template <std::integral T, typename... Tags>
constexpr auto operator++(Strong<T, Tags...>& a) {
   ++a.get();
   return a;
}

/**
 * Decrement the wrapped value (postfix)
 * @param a the strong type to modify
 * @return the value before the operation
 */
template <std::integral T, typename... Tags>
constexpr auto operator--(Strong<T, Tags...>& a, int) {
   auto tmp = a;
   --a.get();
   return tmp;
}

/**
 * Decrement the wrapped value (prefix)
 * @param a the strong type to modify
 * @return the value after the operation
 */
template <std::integral T, typename... Tags>
constexpr auto operator--(Strong<T, Tags...>& a) {
   --a.get();
   return a;
}

/**
 * This mimics a std::span but keeps track of the strong-type information. Use
 * this when you would want to use `const Strong<...>&` as a parameter
 * declaration. In particular this allows assigning strong-type information to
 * slices of a bigger buffer without copying the bytes. E.g:
 *
 *    using Foo = Strong<std::vector<uint8_t>, Foo_>;
 *
 *    void bar(StrongSpan<Foo> foo) { ... }
 *
 *    std::vector<uint8_t> buffer;
 *    BufferSlicer slicer(buffer);
 *    bar(slicer.take<Foo>());  // This does not copy the data from buffer but
 *                              // just annotates the 'Foo' strong-type info.
 */
template <concepts::contiguous_strong_type T>
class StrongSpan final {
      using underlying_span = std::
         conditional_t<std::is_const_v<T>, std::span<const typename T::value_type>, std::span<typename T::value_type>>;

   public:
      /// The element type of the underlying span
      using value_type = typename underlying_span::value_type;

      /// The size type of the underlying span
      using size_type = typename underlying_span::size_type;

      /// The iterator type of the underlying span
      using iterator = typename underlying_span::iterator;

      /// The pointer type of the underlying span
      using pointer = typename underlying_span::pointer;

      /// The const pointer type of the underlying span
      using const_pointer = typename underlying_span::const_pointer;

      /// Default constructor, creates an empty span
      StrongSpan() = default;

      /// Annotate a plain span with this strong type's information
      /// @param span the span to annotate
      explicit StrongSpan(underlying_span span) : m_span(span) {}

      /// Create a span covering the contents of a strong type
      /// @param strong the strong type to view
      // NOLINTNEXTLINE(*-explicit-conversions,*-explicit-constructor)
      StrongSpan(T& strong) : m_span(strong) {}

      // Allows implicit conversion from `StrongSpan<T>` to `StrongSpan<const T>`.
      // Note that this is not bi-directional. Conversion from `StrongSpan<const T>`
      // to `StrongSpan<T>` is not allowed.
      //
      // TODO: Technically, we should be able to phrase this with a `requires std::is_const_v<T>`
      //       instead of the `std::enable_if` constructions. clang-tidy (14 or 15) doesn't seem
      //       to pick up on that (yet?). As a result, for a non-const T it assumes this to be
      //       a declaration of an ordinary copy constructor. The existence of a copy constructor
      //       is interpreted as "not cheap to copy", setting off the `performance-unnecessary-value-param` check.
      //       See also: https://github.com/randombit/botan/issues/3591
      /// Convert a StrongSpan<T> to a StrongSpan<const T>
      /// @param other the span to convert
      template <concepts::contiguous_strong_type T2>
      // NOLINTNEXTLINE(*-explicit-conversions,*-explicit-constructor)
      StrongSpan(const StrongSpan<T2>& other)
         requires(std::is_same_v<T2, std::remove_const_t<T>>)
            : m_span(other.get()) {}

      /// Copy constructor
      /// @param other the span to copy
      StrongSpan(const StrongSpan& other) = default;

      /// Move constructor
      /// @param other the span to move from
      StrongSpan(StrongSpan&& other) = default;

      /// Copy assignment
      /// @param other the span to copy
      /// @return reference to this
      StrongSpan& operator=(const StrongSpan& other) = default;

      /// Move assignment
      /// @param other the span to move from
      /// @return reference to this
      StrongSpan& operator=(StrongSpan&& other) = default;

      ~StrongSpan() = default;

      /**
       * Access the underlying span
       * @returns the underlying std::span without any type constraints
       */
      underlying_span get() const { return m_span; }

      /**
       * Access the underlying span
       * @returns the underlying std::span without any type constraints
       */
      underlying_span get() { return m_span; }

      /// Access the underlying storage
      /// @return a pointer to the first element
      decltype(auto) data() noexcept(noexcept(this->m_span.data())) { return this->m_span.data(); }

      /// Access the underlying storage
      /// @return a const pointer to the first element
      decltype(auto) data() const noexcept(noexcept(this->m_span.data())) { return this->m_span.data(); }

      /// Query the size of the span
      /// @return the number of elements
      decltype(auto) size() const noexcept(noexcept(this->m_span.size())) { return this->m_span.size(); }

      /// Query whether the span is empty
      /// @return true if the span covers no elements
      bool empty() const noexcept(noexcept(this->m_span.empty())) { return this->m_span.empty(); }

      /// Iterate the span
      /// @return an iterator to the first element
      decltype(auto) begin() noexcept(noexcept(this->m_span.begin())) { return this->m_span.begin(); }

      /// Iterate the span
      /// @return a const iterator to the first element
      decltype(auto) begin() const noexcept(noexcept(this->m_span.begin())) { return this->m_span.begin(); }

      /// Iterate the span
      /// @return an iterator one past the last element
      decltype(auto) end() noexcept(noexcept(this->m_span.end())) { return this->m_span.end(); }

      /// Iterate the span
      /// @return a const iterator one past the last element
      decltype(auto) end() const noexcept(noexcept(this->m_span.end())) { return this->m_span.end(); }

      /// Element access
      /// @param i the index of the element
      /// @return reference to the element at index i
      decltype(auto) operator[](typename underlying_span::size_type i) const noexcept { return this->m_span[i]; }

      /// Create a typed subspan of this span
      /// @param offset the index of the first element of the subspan
      /// @param count the number of elements in the subspan
      /// @return a new StrongSpan<T> covering the subspan
      StrongSpan<T> subspan(size_type offset, size_type count = std::dynamic_extent) const {
         return StrongSpan<T>(m_span.subspan(offset, count));
      }

   private:
      underlying_span m_span;
};

}  // namespace Botan

#endif
#ifndef BOTAN_SYMKEY_H_
#define BOTAN_SYMKEY_H_


namespace Botan {

class RandomNumberGenerator;

/**
* Octet String
*/
class BOTAN_PUBLIC_API(2, 0) OctetString final {
   public:
      /**
      * Return the length of this octet string
      * @return size of this octet string in bytes
      */
      size_t length() const { return m_data.size(); }

      /**
      * Return the length of this octet string
      * @return size of this octet string in bytes
      */
      size_t size() const { return m_data.size(); }

      /**
      * Test whether this octet string is empty
      * @return true if this string holds no bytes
      */
      bool empty() const { return m_data.empty(); }

      /**
      * Return the contents of this octet string
      * @return this object as a secure_vector<uint8_t>
      */
      secure_vector<uint8_t> bits_of() const { return m_data; }

      /**
      * Return a pointer to the first byte
      * @return start of this string
      */
      const uint8_t* begin() const { return m_data.data(); }

      /**
      * Return a pointer one past the last byte
      * @return end of this string
      */
      const uint8_t* end() const { return begin() + m_data.size(); }

      /**
      * Format this octet string as a hex string
      * @return this encoded as hex
      */
      std::string to_string() const;

      /**
      * XOR the contents of another octet string into this one
      * @param other octet string
      * @return reference to this
      */
      OctetString& operator^=(const OctetString& other);

      /**
      * Force to have odd parity
      *
      * Deprecated. There is no reason to use this outside of interacting with
      * some very old or weird system which requires DES and also which do not
      * automatically ignore the parity bits.
      */
      BOTAN_DEPRECATED("Why would you need to do this") void set_odd_parity();

      /**
      * Create a new OctetString
      * @param str is a hex encoded string
      */
      explicit OctetString(std::string_view str = "");

      /**
      * Create a new random OctetString
      * @param rng is a random number generator
      * @param len is the desired length in bytes
      */
      OctetString(RandomNumberGenerator& rng, size_t len);

      /**
      * Create a new OctetString
      * @param in is an array
      * @param len is the length of in in bytes
      */
      OctetString(const uint8_t in[], size_t len);

      /**
      * Create a new OctetString
      * @param in a bytestring
      */
      explicit OctetString(std::span<const uint8_t> in) : m_data(in.begin(), in.end()) {}

      /**
      * Create a new OctetString
      * @param in a bytestring
      */
      explicit OctetString(secure_vector<uint8_t> in) : m_data(std::move(in)) {}

   private:
      secure_vector<uint8_t> m_data;
};

/**
* Compare two strings
* @param x an octet string
* @param y an octet string
* @return if x is equal to y
*/
BOTAN_PUBLIC_API(2, 0) bool operator==(const OctetString& x, const OctetString& y);

/**
* Compare two strings
* @param x an octet string
* @param y an octet string
* @return if x is not equal to y
*/
BOTAN_PUBLIC_API(2, 0) bool operator!=(const OctetString& x, const OctetString& y);

/**
* Concatenate two strings
* @param x an octet string
* @param y an octet string
* @return x concatenated with y
*/
BOTAN_PUBLIC_API(2, 0) OctetString operator+(const OctetString& x, const OctetString& y);

/**
* XOR two strings
* @param x an octet string
* @param y an octet string
* @return x XORed with y
*/
BOTAN_PUBLIC_API(2, 0) OctetString operator^(const OctetString& x, const OctetString& y);

/**
* Alternate name for octet string showing intent to use as a key
*/
using SymmetricKey = OctetString;

/**
* Alternate name for octet string showing intent to use as an IV
*/
using InitializationVector = OctetString;

}  // namespace Botan

#endif
#ifndef BOTAN_VERSION_H_
#define BOTAN_VERSION_H_


namespace Botan {

/*
* Get information describing the version
*/

/**
* Get a human-readable single-line string identifying the version of Botan.
* No particular format should be assumed.
* @return version string
*/
BOTAN_PUBLIC_API(2, 0) std::string version_string();

/**
* Same as version_string() except returning a pointer to a statically
* allocated string.
* @return version string
*/
BOTAN_PUBLIC_API(2, 0) const char* version_cstr();

/**
* Return a version string of the form "MAJOR.MINOR.PATCH" where
* each of the values is an integer.
*/
BOTAN_PUBLIC_API(2, 4) std::string short_version_string();

/**
* Same as version_short_string except returning a pointer to the string.
*/
BOTAN_PUBLIC_API(2, 4) const char* short_version_cstr();

/**
* Return the date this version of botan was released, in an integer of
* the form YYYYMMDD. For instance a version released on May 21, 2013
* would return the integer 20130521. If the currently running version
* is not an official release, this function will return 0 instead.
*
* @return release date, or zero if unreleased
*/
BOTAN_PUBLIC_API(2, 0) uint32_t version_datestamp();

/**
* Get the major version number.
* @return major version number
*/
BOTAN_PUBLIC_API(2, 0) uint32_t version_major();

/**
* Get the minor version number.
* @return minor version number
*/
BOTAN_PUBLIC_API(2, 0) uint32_t version_minor();

/**
* Get the patch number.
* @return patch number
*/
BOTAN_PUBLIC_API(2, 0) uint32_t version_patch();

/**
* Returns a string that is set to a revision identifier corresponding to the
* source, or `nullopt` if this could not be determined. It is set for all
* official releases, and for builds that originated from within a git checkout.
*
* @return VC revision
*/
BOTAN_PUBLIC_API(3, 8) std::optional<std::string> version_vc_revision();

/**
* Return any string that is set at build time using the `--distribution-info`
* option. It allows a packager of the library to specify any distribution-specific
* patches. If no value is given at build time, returns `nullopt`.
*
* @return distribution info
*/
BOTAN_PUBLIC_API(3, 8) std::optional<std::string> version_distribution_info();

/**
* Usable for checking that the DLL version loaded at runtime exactly matches the
* compile-time version. Call using BOTAN_VERSION_* macro values, like so:
*
* ```
* Botan::runtime_version_check(BOTAN_VERSION_MAJOR, BOTAN_VERSION_MINOR, BOTAN_VERSION_PATCH);
* ```
*
* It will return an empty string if the versions match, or otherwise an error
* message indicating the discrepancy. This only is useful in dynamic libraries,
* where it is possible to compile and run against different versions.
*/
BOTAN_PUBLIC_API(2, 0) std::string runtime_version_check(uint32_t major, uint32_t minor, uint32_t patch);

/**
* Certain build-time options, used for testing, result in a binary which is not
* safe for use in a production system. This function can be used to test for such
* a configuration at runtime.
*
* Currently these unsafe conditions include:
*
* - Unsafe fuzzer mode (--unsafe-fuzzer-mode) which intentionally disables various
*   checks in order to improve the effectiveness of fuzzing.
* - Terminate on asserts (--unsafe-terminate-on-asserts) which intentionally aborts
*   if any internal assertion failure occurs, rather than throwing an exception.
*/
BOTAN_PUBLIC_API(3, 8) bool unsafe_for_production_build();

// NOLINTBEGIN(*-macro-usage)

/*
* Macros for compile-time version checks
*
* Return a value that can be used to compare versions. The current
* (compile-time) version is available as the macro BOTAN_VERSION_CODE. For
* instance, to choose one code path for version 3.1.0 and later, and another
* code path for older releases:
*
* ```
* #if BOTAN_VERSION_CODE >= BOTAN_VERSION_CODE_FOR(3,1,0)
*    // 3.1+ code path
* #else
*    // code path for older versions
* #endif
* ```
*/
#define BOTAN_VERSION_CODE_FOR(a, b, c) (((a) << 16) | ((b) << 8) | (c))

/**
* Compare using BOTAN_VERSION_CODE_FOR, as in
*  # if BOTAN_VERSION_CODE < BOTAN_VERSION_CODE_FOR(1,8,0)
*  #    error "Botan version too old"
*  # endif
*/
#define BOTAN_VERSION_CODE BOTAN_VERSION_CODE_FOR(BOTAN_VERSION_MAJOR, BOTAN_VERSION_MINOR, BOTAN_VERSION_PATCH)

// NOLINTEND(*-macro-usage)

}  // namespace Botan

#endif

#endif // BOTAN_AMALGAMATION_H_
