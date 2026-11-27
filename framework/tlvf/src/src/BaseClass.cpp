/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2016-2020 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include <tlvf/BaseClass.h>
#include <tlvf/ClassList.h>
#include <tlvf/tlvflogging.h>

BaseClass::BaseClass(uint8_t *buff, const size_t buff_len, const bool parse)
    : m_buff__(buff), m_buff_ptr__(buff), m_buff_len__(buff_len), m_parse__(parse)
{
}

uint8_t *BaseClass::getBuffPtr() { return m_buff_ptr__; }
uint8_t *BaseClass::getStartBuffPtr() { return m_buff__; }
size_t BaseClass::getBuffRemainingBytes(void *start)
{
    return (m_buff_len__ -
            (size_t)(((uint8_t *)(start ? start : m_buff_ptr__)) - ((uint8_t *)m_buff__)));
}

size_t BaseClass::getLen() { return (size_t)((uint8_t *)m_buff_ptr__ - (uint8_t *)m_buff__); }

bool BaseClass::isInitialized() { return m_init_succeeded; }

/**
 * @brief Increments m_buff_ptr__ pointer while avoiding out-of-bounds accesses.

 * @param length size to increment by.
 * @return true if incrementation is possible.
 * @return false if incrementation is not possible and the process should be halted to avoid a segfault.
 */
bool BaseClass::buffPtrIncrementSafe(size_t length)
{
    if (getBuffRemainingBytes() < length) {
        return false;
    }
    m_buff_ptr__ += length;
    return true;
}

bool BaseClass::buffPtrIncrementSafeOrLog(size_t length)
{
    if (!buffPtrIncrementSafe(length)) {
        LOG(ERROR) << "buffPtrIncrementSafe(" << std::dec << length << ") Failed!";
        return false;
    }
    return true;
}

int BaseClass::finalize_begin(size_t &tailroom)
{
    tailroom = 0;
    if (m_parse__) {
        TLVF_LOG(DEBUG) << "finalize() called but m_parse__ is set";
        return 0;
    }
    if (m_finalized__) {
        TLVF_LOG(DEBUG) << "finalize() called for already finalized class";
        return 0;
    }
    if (!isPostInitSucceeded()) {
        TLVF_LOG(ERROR) << "post init check failed";
        return -1;
    }
    if (m_inner__) {
        if (!m_inner__->finalize()) {
            TLVF_LOG(ERROR) << "m_inner__->finalize() failed";
            return -1;
        }
        tailroom = m_inner__->getMessageBuffLength() - m_inner__->getMessageLength();
        m_buff_ptr__ -= tailroom;
    }
    return 1;
}
