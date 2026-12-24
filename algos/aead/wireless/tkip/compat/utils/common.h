/* NextSSL compat header (not upstream code): the few hostap helpers used by the kept parts of tkip.c, wep.c and crc32.c */
#ifndef NS_HOSTAP_COMMON_H
#define NS_HOSTAP_COMMON_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
#define os_memcpy memcpy
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define le_to_host16(x) ((u16)((u16)(x) >> 8 | (u16)(x) << 8))
#else
#define le_to_host16(x) (x)
#endif
#define WPA_GET_LE32(a) ((u32)(a)[0] | (u32)(a)[1] << 8 | (u32)(a)[2] << 16 | (u32)(a)[3] << 24)
#define WPA_PUT_LE16(a, v) do { (a)[1] = (u8)((u16)(v) >> 8); (a)[0] = (u8)(v); } while (0)
#define WPA_PUT_LE32(a, v) do { u32 v_ = (v); (a)[3] = (u8)(v_ >> 24); (a)[2] = (u8)(v_ >> 16); (a)[1] = (u8)(v_ >> 8); (a)[0] = (u8)v_; } while (0)
u32 ieee80211_crc32(const u8 *frame, size_t frame_len);
#endif
