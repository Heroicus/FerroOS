# SPDX-License-Identifier: GPL-2.0-only
"""Run OpenWrt's generic partner-profile Non-Inheritance builder on real IE buffers."""
from pathlib import Path
import subprocess
import tempfile
import unittest

PATCH = (Path(__file__).resolve().parents[2] / 'package/network/services/hostapd'
         / 'patches/184-ap-mld-list-the-elements-a-link-profile-does-not-carry.patch')

PREFIX = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint8_t u8;
enum { WLAN_EID_EXTENSION=255, WLAN_EID_EXT_NON_INHERITANCE=56,
       EHT_ML_MAX_STA_PROF_LEN=64, WLAN_STATUS_SUCCESS=0 };
struct element { u8 id, datalen, data[]; };
#define for_each_element(e,d,l) \
    for ((e) = (const struct element *)(d); \
         (d)+(l)-(const u8 *)(e) >= 2 && \
         (d)+(l)-(const u8 *)(e) >= 2+(e)->datalen; \
         (e) = (const struct element *)((e)->data + (e)->datalen))
#define os_memcpy memcpy
#define BIT(n) (1U << (n))
#define WPA_PUT_LE16(p, v) do { (p)[0]=(v); (p)[1]=0; } while (0)
#define hostapd_own_capab_info(h) 0
#define ieee80211_ml_profile_rsn(...) ((void)0)
struct hostapd_data { u8 ies[60]; size_t len; };
struct sta_info { struct hostapd_data *origin; };
struct mld_link_info { u8 status, data[64]; size_t len; };
static struct sta_info *hostapd_ml_get_assoc_sta(struct hostapd_data *h,
        struct sta_info *sta, struct hostapd_data **ap) {
    (void)h;
    *ap = sta ? sta->origin : NULL;
    return sta;
}
static u8 *ieee80211_ml_link_elems(struct hostapd_data *h, struct sta_info *sta,
        u8 *p, u8 *end, const u8 *rsne, const u8 *rsnxe) {
    (void)sta; (void)rsne; (void)rsnxe;
    assert(h->len <= (size_t)(end - p));
    memcpy(p, h->ies, h->len);
    return p + h->len;
}
static bool has_ie(const u8 *p, size_t n, int id, int ext) {
    const struct element *e;
    for_each_element(e,p,n)
        if (e->id==id && (ext<0 || (e->datalen && e->data[0]==ext)))
            return true;
    return false;
}
#define get_ie(p,n,id) has_ie(p,n,id,-1)
#define get_ie_ext(p,n,id) has_ie(p,n,255,id)
'''

MAIN = r'''
    link->len = p - buf;
    memcpy(link->data, buf, link->len);
}
int main(void) {
    struct hostapd_data high = {{192,0, 191,0, 1,1,12, 255,1,35}, 10};
    struct hostapd_data low = {{1,1,12, 255,1,35}, 6};
    struct sta_info sta = {&high};
    struct mld_link_info link = {0};
    const u8 vht[] = {255,5,56,2,191,192,0};
    const u8 partial[] = {255,5,56,1,192,1,35};
    ieee80211_ml_build_assoc_resp(&low,&link,&sta,false);
    assert(link.len==4+low.len+sizeof(vht));
    assert(!memcmp(link.data+4,low.ies,low.len));
    assert(!memcmp(link.data+4+low.len,vht,sizeof(vht)));
    /* Reconfiguration and the reporting link itself inherit nothing. */
    ieee80211_ml_build_assoc_resp(&low,&link,&sta,true);
    assert(link.len==4+low.len);
    ieee80211_ml_build_assoc_resp(&high,&link,&sta,false);
    assert(link.len==4+high.len);
    ieee80211_ml_build_assoc_resp(&low,&link,NULL,false);
    assert(link.len==4+low.len);
    link.status=1;
    ieee80211_ml_build_assoc_resp(&low,&link,&sta,false);
    assert(link.len==4);
    link.status=0;
    /* Explicit VHT capability stays; only operation and the missing extension are listed. */
    low=(struct hostapd_data){{1,1,12, 191,0},5};
    ieee80211_ml_build_assoc_resp(&low,&link,&sta,false);
    assert(link.len==4+low.len+sizeof(partial));
    assert(!memcmp(link.data+4+low.len,partial,sizeof(partial)));
    low=high;
    ieee80211_ml_build_assoc_resp(&low,&link,&sta,false);
    assert(link.len==4+low.len);
    /* No space for a trailing element: retain the entire explicit profile. */
    low=(struct hostapd_data){{1,58},60};
    ieee80211_ml_build_assoc_resp(&low,&link,&sta,false);
    assert(link.len==64 && !memcmp(link.data+4,low.ies,60));
}
'''


class MloProfileTest(unittest.TestCase):
    def test_noninherit(self):
        patch = PATCH.read_text()
        body = patch.split('+++ b/src/ap/ieee802_11.c\n', 1)[1].split('--- a/', 1)[0]
        post = '\n'.join(line[1:] for line in body.splitlines() if line.startswith((' ', '+')))
        helpers = post[post.index('static void ieee80211_ml_non_inherit('):post.index('static bool ml_elem_equal(')]
        builder = post[post.index('void ieee80211_ml_build_assoc_resp('):].split('\nout:', 1)[0] + '\nout:\n'
        self.assertIn('p = hostapd_eid_vht_capabilities(', post)
        self.assertIn('p = hostapd_eid_vht_operation(', post)
        self.assertIn('ieee80211_ml_build_assoc_resp(hapd, link, sta, false);', post)
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-x', 'c', '-',
                            '-o', 'test'], cwd=directory, input=PREFIX + helpers + builder + MAIN, text=True, check=True)
            subprocess.run(['./test'], cwd=directory, check=True)


if __name__ == '__main__':
    unittest.main()
