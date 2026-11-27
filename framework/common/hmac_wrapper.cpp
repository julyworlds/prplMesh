#include "hmac_wrapper.h"

#include <algorithm>
#include <mbedtls/md.h>

#include <mapf/common/logger.h>

hmac_wrapper::hmac_wrapper(const uint8_t *key, size_t key_length)
    : m_ctx(new mbedtls_md_context_t)
{
    mbedtls_md_init(m_ctx.get());

    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!info || mbedtls_md_setup(m_ctx.get(), info, 1) != 0 ||
        mbedtls_md_hmac_starts(m_ctx.get(), key, key_length) != 0) {
        MAPF_ERR("HMAC init failed");
        mbedtls_md_free(m_ctx.get());
        m_ctx.reset();
    }
}

hmac_wrapper::~hmac_wrapper()
{
    if (m_ctx) {
        mbedtls_md_free(m_ctx.get());
    }
}

bool hmac_wrapper::update(const uint8_t *message, size_t message_length)
{
    if (!m_ctx) {
        MAPF_ERR("HMAC context not initialized");
        return false;
    }

    if (mbedtls_md_hmac_update(m_ctx.get(), message, message_length) != 0) {
        MAPF_ERR("HMAC update failed");
        return false;
    }

    return true;
}

bool hmac_wrapper::digest(uint8_t *digest, size_t digest_length)
{
    if (!m_ctx) {
        MAPF_ERR("HMAC context not initialized");
        return false;
    }

    uint8_t out[32];
    if (mbedtls_md_hmac_finish(m_ctx.get(), out) != 0) {
        MAPF_ERR("HMAC final failed");
        return false;
    }
    std::copy_n(out, std::min(digest_length, sizeof(out)), digest);

    return true;
}
