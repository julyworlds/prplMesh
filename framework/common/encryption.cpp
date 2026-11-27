/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2017 Broadband Forum
 * SPDX-FileCopyrightText: 2019-2020 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

/*
 * Parts of this file are adapted from Broadband Forum meshComms
 * https://github.com/BroadbandForum/meshComms
 * under the BSD-2-Clause-Patent license.
 *
 *  Copyright (c) 2017, Broadband Forum
 *
 *  Redistribution and use in source and binary forms, with or without
 *  modification, are permitted provided that the following conditions are
 *  met:
 *
 *  1. Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *
 *  2. Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in the
 *     documentation and/or other materials provided with the distribution.
 *
 *  Subject to the terms and conditions of this license, each copyright
 *  holder and contributor hereby grants to those receiving rights under
 *  this license a perpetual, worldwide, non-exclusive, no-charge,
 *  royalty-free, irrevocable (except for failure to satisfy the
 *  conditions of this license) patent license to make, have made, use,
 *  offer to sell, sell, import, and otherwise transfer this software,
 *  where such license applies only to those patent claims, already
 *  acquired or hereafter acquired, licensable by such copyright holder or
 *  contributor that are necessarily infringed by:
 *
 *  (a) their Contribution(s) (the licensed copyrights of copyright holders
 *      and non-copyrightable additions of contributors, in source or binary
 *      form) alone; or
 *
 *  (b) combination of their Contribution(s) with the work of authorship to
 *      which such Contribution(s) was added by such copyright holder or
 *      contributor, if, at the time the Contribution is added, such addition
 *      causes such combination to be necessarily infringed. The patent
 *      license shall not apply to any other combinations which include the
 *      Contribution.
 *
 *  Except as expressly stated above, no rights or licenses from any
 *  copyright holder or contributor is granted under this license, whether
 *  expressly, by implication, estoppel or otherwise.
 *
 *  DISCLAIMER
 *
 *  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
 *  IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 *  TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 *  PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 *  HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 *  INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 *  BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 *  OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 *  ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
 *  TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
 *  USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 *  DAMAGE.
 */

#include <arpa/inet.h>
#include <cstddef>
#include <mapf/common/encryption.h>
#include <mapf/common/err.h>
#include <mapf/common/logger.h>

#include "hmac_wrapper.h"

#include <mbedtls/aes.h>
#include <mbedtls/bignum.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha256.h>

namespace mapf {
namespace encryption {

static bool generate_random_bytestream(uint8_t *buf, unsigned len)
{
    std::ifstream urandom("/dev/urandom");
    urandom.read(reinterpret_cast<char *>(buf), len);
    return urandom.good();
}

/**
  Diffie-Hellman group 5, see RFC3526
*/
const uint8_t diffie_hellman::dh1536_p[] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE4, 0x5B, 0x3D, 0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05,
    0x98, 0xDA, 0x48, 0x36, 0x1C, 0x55, 0xD3, 0x9A, 0x69, 0x16, 0x3F, 0xA8, 0xFD, 0x24, 0xCF, 0x5F,
    0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96, 0x1C, 0x62, 0xF3, 0x56, 0x20, 0x85, 0x52, 0xBB,
    0x9E, 0xD5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6D, 0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04,
    0xF1, 0x74, 0x6C, 0x08, 0xCA, 0x23, 0x73, 0x27, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
};

const uint8_t diffie_hellman::dh1536_g[] = {0x02};

/* RAII helper for mbedtls_mpi */
namespace {
struct mpi {
    mbedtls_mpi v;
    mpi() { mbedtls_mpi_init(&v); }
    ~mpi() { mbedtls_mpi_free(&v); }
    mpi(const mpi &) = delete;
    mpi &operator=(const mpi &) = delete;
    mbedtls_mpi *operator&() { return &v; }
};
} // namespace

diffie_hellman::diffie_hellman() : m_pubkey(nullptr)
{
    MAPF_DBG("Generating DH keypair");

    mpi p, g, x, y;

    if (mbedtls_mpi_read_binary(&p, dh1536_p, sizeof(dh1536_p)) != 0 ||
        mbedtls_mpi_read_binary(&g, dh1536_g, sizeof(dh1536_g)) != 0) {
        MAPF_ERR("Failed to set DH p and g");
        return;
    }

    // Private exponent: random, 1 < x < p - 1 (top bit cleared so x < p)
    do {
        if (!generate_random_bytestream(m_privkey, sizeof(m_privkey))) {
            MAPF_ERR("Failed to generate DH private key");
            return;
        }
        m_privkey[0] &= 0x7f;
        if (mbedtls_mpi_read_binary(&x, m_privkey, sizeof(m_privkey)) != 0) {
            MAPF_ERR("Failed to read DH private key");
            return;
        }
    } while (mbedtls_mpi_cmp_int(&x, 1) <= 0);

    // Public key: y = g^x mod p
    if (mbedtls_mpi_exp_mod(&y, &g, &x, &p, nullptr) != 0) {
        MAPF_ERR("Failed to generate DH key");
        return;
    }

    if (!generate_random_bytestream(m_nonce, sizeof(m_nonce))) {
        MAPF_ERR("Failed to generate nonce");
        return;
    }

    m_pubkey_length = mbedtls_mpi_size(&y);
    m_pubkey        = new uint8_t[m_pubkey_length];
    if (mbedtls_mpi_write_binary(&y, m_pubkey, m_pubkey_length) != 0) {
        MAPF_ERR("Failed to convert public key");
        delete[] m_pubkey;
        m_pubkey = nullptr;
        return;
    }

    MAPF_INFO("DH keypair generated");
}

diffie_hellman::~diffie_hellman()
{
    delete[] m_pubkey;
    mbedtls_platform_zeroize(m_privkey, sizeof(m_privkey));
}

bool diffie_hellman::compute_key(uint8_t *key, size_t &key_length, const uint8_t *remote_pubkey,
                                 size_t remote_pubkey_length) const
{
    if (!m_pubkey) {
        return false;
    }

    MAPF_DBG("Computing DH shared key");

    if (key_length < sizeof(dh1536_p)) {
        MAPF_ERR("Output buffer for DH shared key to small: ")
            << key_length << " < " << sizeof(dh1536_p);
        return false;
    }

    mpi p, x, y, p_minus_1, k;

    if (mbedtls_mpi_read_binary(&p, dh1536_p, sizeof(dh1536_p)) != 0 ||
        mbedtls_mpi_read_binary(&x, m_privkey, sizeof(m_privkey)) != 0 ||
        mbedtls_mpi_read_binary(&y, remote_pubkey, remote_pubkey_length) != 0 ||
        mbedtls_mpi_sub_int(&p_minus_1, &p, 1) != 0) {
        MAPF_ERR("Failed to set DH remote_pub_key");
        return false;
    }

    // Reject degenerate peer keys: 1 < y < p - 1
    if (mbedtls_mpi_cmp_int(&y, 1) <= 0 || mbedtls_mpi_cmp_mpi(&y, &p_minus_1) >= 0) {
        MAPF_ERR("Invalid DH remote_pub_key");
        return false;
    }

    if (mbedtls_mpi_exp_mod(&k, &y, &x, &p, nullptr) != 0) {
        MAPF_ERR("Failed to compute DH shared key");
        return false;
    }

    // Zero padded to the size of p, as required by WSC for the DHKey
    key_length = sizeof(dh1536_p);
    if (mbedtls_mpi_write_binary(&k, key, key_length) != 0) {
        MAPF_ERR("Failed to compute DH shared key");
        return false;
    }

    return true;
}

bool create_iv(uint8_t *iv, unsigned iv_length)
{
    return generate_random_bytestream(iv, iv_length);
}

sha256::sha256() : m_ctx(new mbedtls_sha256_context)
{
    mbedtls_sha256_init(m_ctx);
    if (mbedtls_sha256_starts(m_ctx, 0) != 0) {
        MAPF_ERR("Failed to create sha256");
        mbedtls_sha256_free(m_ctx);
        delete m_ctx;
        m_ctx = nullptr;
    }
}

sha256::~sha256()
{
    if (m_ctx) {
        mbedtls_sha256_free(m_ctx);
        delete m_ctx;
    }
}

bool sha256::update(const uint8_t *message, size_t message_length)
{
    if (!m_ctx) {
        return false;
    }
    return mbedtls_sha256_update(m_ctx, message, message_length) == 0;
}

bool sha256::digest(uint8_t *digest)
{
    if (!m_ctx) {
        return false;
    }
    return mbedtls_sha256_finish(m_ctx, digest) == 0;
}

/* AES-128-CBC with PKCS#7 padding */
bool aes_encrypt(const uint8_t *key, const uint8_t *iv, uint8_t *plaintext, int plen,
                 uint8_t *ciphertext, int &clen)
{
    /* Verify that the ciphertext buffer has enough storage room
     * for the block size alignment padding.
     */
    int padlen = 16 - (plen % 16);
    if (plen < 0 || clen < plen + padlen) {
        LOG(ERROR) << "Insufficient room for padding in ciphertext buffer" << std::endl
                   << "plaintext len: " << plen << std::endl
                   << "ciphertext len: " << clen << std::endl
                   << "padlen: " << padlen;
        return false;
    }

    std::copy_n(plaintext, plen, ciphertext);
    std::fill_n(ciphertext + plen, padlen, static_cast<uint8_t>(padlen));

    uint8_t iv_copy[16];
    std::copy_n(iv, sizeof(iv_copy), iv_copy);

    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    bool ok = mbedtls_aes_setkey_enc(&ctx, key, 128) == 0 &&
              mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_ENCRYPT, plen + padlen, iv_copy, ciphertext,
                                    ciphertext) == 0;
    mbedtls_aes_free(&ctx);

    if (!ok) {
        MAPF_ERR("AES encryption failed");
        return false;
    }
    clen = plen + padlen;
    return true;
}

bool aes_decrypt(const uint8_t *key, const uint8_t *iv, uint8_t *ciphertext, int clen,
                 uint8_t *plaintext, int &plen)
{
    /*
     * Same requirement as with the previous OpenSSL implementation: the
     * output buffer must have room for clen + one block.
     */
    if (plen < clen + 16) {
        LOG(ERROR) << "Insufficient room for final block (padding) format check";
        return false;
    }
    if (clen <= 0 || clen % 16 != 0) {
        MAPF_ERR("AES decryption failed: bad ciphertext length " << clen);
        return false;
    }

    uint8_t iv_copy[16];
    std::copy_n(iv, sizeof(iv_copy), iv_copy);

    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    bool ok = mbedtls_aes_setkey_dec(&ctx, key, 128) == 0 &&
              mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_DECRYPT, clen, iv_copy, ciphertext,
                                    plaintext) == 0;
    mbedtls_aes_free(&ctx);

    if (!ok) {
        MAPF_ERR("AES decryption failed");
        return false;
    }

    // Check and strip the PKCS#7 padding
    uint8_t padlen = plaintext[clen - 1];
    if (padlen == 0 || padlen > 16) {
        MAPF_ERR("AES decryption failed: bad padding");
        return false;
    }
    for (int i = clen - padlen; i < clen; i++) {
        if (plaintext[i] != padlen) {
            MAPF_ERR("AES decryption failed: bad padding");
            return false;
        }
    }
    plen = clen - padlen;
    return true;
}

void copy_pubkey(const diffie_hellman &dh, uint8_t *dest)
{
    int padding = dh.max_pubkey_length - dh.pubkey_length();
    mapf_assert(padding >= 0);
    std::fill_n(dest, padding, 0);
    std::copy_n(dh.pubkey(), dh.pubkey_length(), dest + padding);
}

void wps_calculate_keys(const diffie_hellman &dh, const uint8_t *remote_pubkey,
                        size_t remote_pubkey_length, const uint8_t *m1_nonce, const uint8_t *mac,
                        const uint8_t *m2_nonce, uint8_t *authkey, uint8_t *keywrapkey)
{
    uint8_t shared_secret[192];
    size_t shared_secret_length = sizeof(shared_secret);

    dh.compute_key(shared_secret, shared_secret_length, remote_pubkey, remote_pubkey_length);
    // Zero pad the remaining part
    std::fill(shared_secret + shared_secret_length, shared_secret + sizeof(shared_secret), 0);

    sha256 sha;
    sha.update(shared_secret, shared_secret_length);

    uint8_t key[32];
    sha.digest(key);

    hmac_wrapper hmac(key, sizeof(key));
    hmac.update(m1_nonce, 16);
    hmac.update(mac, 6);
    hmac.update(m2_nonce, 16);

    uint8_t kdk[32];
    hmac.digest(kdk, 32);

    // Finally, take "kdk" and using a function provided in the "Wi-Fi
    // simple configuration" standard, obtain THREE KEYS that we will use
    // later ("authkey", "keywrapkey" and "emsk")
    union {
        struct {
            uint8_t authkey[32];
            uint8_t keywrapkey[16];
            // cppcheck-suppress unusedStructMember
            uint8_t emsk[32];
        } keys;
        uint8_t buf[3][32];
    } keys;

    // This is the key derivation function used in the WPS standard to obtain a
    // final hash that is later used for encryption.
    //
    // The output is stored in the memory buffer pointed by 'res', which must be
    // "SHA256_MAC_LEN" bytes long (ie. 're_len' must always be "SHA256_MAC_LEN",
    // even if it is an input argument)

    uint32_t kdf_key_length = htonl(sizeof(keys.keys) * 8);

    std::string personalization_string("Wi-Fi Easy and Secure Key Derivation");
    for (unsigned iter = 1; iter < sizeof(keys) / 32; iter++) {
        uint32_t kdf_iter = htonl(iter);

        hmac_wrapper hmac_iter(kdk, sizeof(kdk));
        hmac_iter.update(reinterpret_cast<const uint8_t *>(&kdf_iter), sizeof(kdf_iter));
        hmac_iter.update(reinterpret_cast<const uint8_t *>(personalization_string.data()),
                         personalization_string.length());
        hmac_iter.update(reinterpret_cast<const uint8_t *>(&kdf_key_length),
                         sizeof(kdf_key_length));
        static_assert(sizeof(keys.buf[1]) == 32, "Correct size");
        hmac_iter.digest(keys.buf[iter - 1], 32);
    }
    std::copy(keys.keys.authkey, keys.keys.authkey + sizeof(keys.keys.authkey), authkey);
    std::copy(keys.keys.keywrapkey, keys.keys.keywrapkey + sizeof(keys.keys.keywrapkey),
              keywrapkey);
}

bool kwa_compute(const uint8_t *authkey, uint8_t *data, uint32_t data_len, uint8_t *kwa)
{
    uint8_t hmac_[32];
    hmac_wrapper hmac_kwa(authkey, 32);
    if (!hmac_kwa.update(data, data_len))
        return false;
    if (!hmac_kwa.digest(hmac_, 32))
        return false;
    std::copy_n(hmac_, 8, kwa);
    return true;
}

} // namespace encryption
} // namespace mapf
