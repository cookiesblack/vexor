/* vexor_crc32.c -- portable CRC-32 (IEEE 802.3, reflected, poly 0xEDB88320).

   Shared by the Vexor packer (host) and the injected guard so both compute the
   integrity value identically. Freestanding: no libc, no static tables that
   need relocation, safe to compile into a position-independent guard blob.

   Part of Vexor (a fork of UPX). Original UPX notices are retained project-wide.
 */
#include "vexor_guard.h"

uint32_t vexor_crc32(const void *data, uint32_t len) {
    const uint8_t *p = (const uint8_t *) data;
    uint32_t crc = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t) -(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}
