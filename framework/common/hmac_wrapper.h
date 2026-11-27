#ifndef HMAC_WRAPPER_H
#define HMAC_WRAPPER_H

#include <cstddef>
#include <cstdint>
#include <memory>

struct mbedtls_md_context_t;

/* HMAC-SHA256 (mbed TLS backend) */
class hmac_wrapper {
public:
    hmac_wrapper(const uint8_t *key, size_t key_length);
    ~hmac_wrapper();

    bool update(const uint8_t *message, size_t message_length);
    bool digest(uint8_t *digest, size_t digest_length);

private:
    std::unique_ptr<mbedtls_md_context_t> m_ctx;
};

#endif // HMAC_WRAPPER_H
