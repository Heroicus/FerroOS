#!/usr/bin/env python3
"""Compile and run hostapd ubus lifecycle and BTM fixtures without radio access."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
UBUS = ROOT / 'package/network/services/hostapd/src/src/ap/ubus.c'


def parts(source):
    """Use original C lifecycle functions and exact patched field emission blocks."""
    def sub(start, end):
        i = source.index(start)
        return source[i:source.index(end, i)]
    lifecycle = sub('static uintptr_t reconnect_generation;', 'static bool hostapd_ubus_init(')
    lifecycle += sub('static void ubus_connect_timeout(void *eloop_data, void *user_ctx)\n{',
                     'void hostapd_ubus_add_iface(')
    mld = '#ifdef CONFIG_IEEE80211BE\n' + sub(
        'struct hostapd_ubus_mld {', 'static inline struct hostapd_ubus_bss *hostapd_ubus_obj_state(')
    registration = sub('static void hostapd_ubus_obj_add(', 'static void\nhostapd_ubus_vlan_action(')
    status = sub('hostapd_bss_get_status(', '\nenum {')
    dfs = next(line for line in status.splitlines() if '"cac_active"' in line)
    status = status[status.index('blobmsg_add_string(&b, "status"'):status.index('\n\tmemset(ssid,')] + dfs
    clients = sub('hostapd_bss_clients_add(', '\nstatic int\nhostapd_bss_get_clients')
    clients = clients[clients.index('#ifdef CONFIG_IEEE80211BE'):clients.index('#ifdef CONFIG_MBO')]
    btm = sub('enum {\n\tBSS_TR_ADDR,', '\n}\n#endif\n\n#ifdef CONFIG_AIRTIME_POLICY') + '\n}\n'
    return mld + lifecycle + registration + '\nstatic void status(struct hostapd_data *hapd) {\n' + status + '''
}
static void client(struct hostapd_data *hapd, struct sta_info *sta) {
''' + clients + '\n}\n' + btm


PRELUDE = r'''
#define _GNU_SOURCE 1
#define _DARWIN_C_SOURCE 1
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
struct object_type { int methods, n_methods; };
struct ubus_object { const char *name; u32 id; struct object_type *type; int methods,n_methods; void *subscribe_cb; };
struct ubus_context { struct { bool eof; } sock; };
struct dl_list { struct dl_list *next; };
struct hostapd_ubus_bss {
    struct ubus_object obj;
    struct dl_list pending;
    int banned, robust_av_disallow_num[1], mgmt_flags; void *robust_av_disallow[1];
    bool mld, mld_link;
};
#define __HOSTAPD_ROBUST_AV_MAX 0
#define hostapd_ubus_deauth_flush(h) ((void)0)
#define hostapd_bss_flush_bans(u) ((void)0)
#define MAX_NUM_MLD_LINKS 16
struct hostapd_mld { struct hostapd_data *fbss; };
#define DEFINE_DL_LIST(name) struct dl_list name
#define dl_list_for_each(p,head,ty,member) for ((p)=(ty *)(head)->next; (p); (p)=NULL)
#define dl_list_add(head,item) do { assert(!(head)->next); (head)->next=(item); } while(0)
#define __hostapd_bss_mgmt_enable(h,flags) ((void)0)
#define hostapd_rrm_nr_set_list(h,list) ((void)0)
#define os_zalloc(n) calloc(1,n)
#define IFNAMSIZ 16
#define os_snprintf snprintf
#define os_free free
#define hostapd_bss_subscribe_cb NULL
#define MBO_TRANSITION_REASON_UNSPECIFIED 0
#define MBO_CELL_PREF_NO_USE 1
#define dl_list_for_each_safe(p,tmp,list,ty,member) for ((p)=queued; (p); (p)=NULL)
#define dl_list_add_tail(head,item) do { queued=container_of(item,struct hostapd_ubus_bss,pending); (item)->next=(item); } while(0)
#ifdef CONFIG_IEEE80211BE
#define dl_list_del(item) do { if ((item)==ubus_mlds.next) ubus_mlds.next=NULL; else queued=NULL; (item)->next=NULL; } while(0)
#else
#define dl_list_del(item) do { queued=NULL; (item)->next=NULL; } while(0)
#endif
static struct hostapd_ubus_bss *queued;
#define eloop_is_timeout_registered(...) (!!pending.fn)
struct ubus_request_data { int ignored; };
struct blob_attr { u32 val; };
struct blobmsg_policy { const char *name; int type; };
struct config { const char *iface, *bssid; int mesh;
#ifdef CONFIG_IEEE80211BE
    bool mld_ap;
    int dtim_period, wmm_uapsd;
#endif
};
struct driver { const char *name; };
struct hostapd_iface { const char *state; bool cac_started; };
#define hostapd_state_text(state) (state)
struct sta_info { bool mld; unsigned mld_assoc_link_id; };
struct hostapd_data {
    struct config *conf;
    struct hostapd_iface *iface;
    struct driver *driver;
    struct hostapd_ubus_bss ubus;
#ifdef CONFIG_IEEE80211BE
    struct hostapd_mld *mld;
    unsigned int mld_link_id;
    struct { unsigned steered, fallback_admit; } mlo_probe;
    const char *own_addr;
#endif
};
static struct object_type wired_object_type, bss_object_type;
static struct ubus_context context, *ctx;
static int ctx_ref, failures, calls, removed, freed, errors;
static const char *ifname,*bssid,*ap_state;
static bool cac_active;
static int n_if,n_id,n_addr,n_client;
static unsigned link, is_mld, dtim, uapsd;
static unsigned steered, fallback, setup, n_setup, n_stats;
static struct blob_attr *params[20];
static unsigned reason, pref, delay, imminent, abridged_out, timer;
#define CONFIG_MESH 1
#define MESH_ENABLED 1
#define ETH_ALEN 6
#define BLOBMSG_TYPE_BOOL 1
#define BLOBMSG_TYPE_INT32 2
#define BLOBMSG_TYPE_STRING 3
#define BLOBMSG_TYPE_ARRAY 4
#define UBUS_STATUS_INVALID_ARGUMENT 2
#define container_of(p,t,m) ((t *)((char *)(p)-offsetof(t,m)))
#define avl_init(...) ((void)0)
#define wpa_printf(...) (++errors)
#define uloop_fd_delete(...) ((void)0)
typedef void (*timeout_fn)(void *,void *);
struct pending_event { timeout_fn fn; void *data, *token; };
static struct pending_event pending;
static int reconnects, attached, retry;
static void hostapd_ubus_connection_lost(struct ubus_context *lost);
static void eloop_register_timeout(int s, int us, timeout_fn fn, void *data, void *token) {
    assert(s==1 && !us && !pending.fn);
    pending=(struct pending_event){fn,data,token};
}
static void eloop_cancel_timeout(timeout_fn fn,void *data,void *token) {
    if (pending.fn==fn && pending.data==data && pending.token==token)
        pending=(struct pending_event){0};
}
static void fire_event(void) {
    struct pending_event e=pending;
    assert(e.fn);
    pending=(struct pending_event){0};
    e.fn(e.data,e.token);
}
static void ubus_free(struct ubus_context *old) {
    assert(!pending.fn && !ctx && old==&context);
    ++freed;
}
static int ubus_reconnect(struct ubus_context *c,void *path) {
    assert(c && c==ctx && !path);
    ++reconnects;
    if (retry==2) hostapd_ubus_connection_lost(c);
    return retry;
}
static void ubus_add_uloop(struct ubus_context *c) {
    assert(c && c==ctx);
    ++attached;
}
static bool hostapd_ubus_init(void) { ctx=&context; return true; }
static int ubus_add_object(struct ubus_context *c,struct ubus_object *o) {
    assert(c && o->name); o->id=++calls; return failures;
}
static void ubus_remove_object(struct ubus_context *c,struct ubus_object *o) {
    assert(c && o->id && o->name); ++removed; o->id=0;
}
#define MAC2STR(addr) (addr)
#define blobmsg_printf(b,k,fmt,v) do { assert(!strcmp(k,"bssid")); ++n_addr; bssid=(v); } while(0)
#define blobmsg_add_string(b,k,v) do { if (!strcmp(k,"status")) ap_state=(v); else { assert(!strcmp(k,"ifname")); ++n_if; ifname=(v); } } while(0)
#define blobmsg_add_u32(b,k,v) do { \
    if (!strcmp(k,"mlo_5g_steered")) { steered=(v); ++n_stats; } \
    else if (!strcmp(k,"mlo_5g_fallback_admit")) { fallback=(v); ++n_stats; } \
    else if (!strcmp(k,"mld_assoc_link_id")) { setup=(v); ++n_setup; } \
    else if (!strcmp(k,"dtim_period")) dtim=(v); \
    else if (!strcmp(k,"uapsd_advertisement_enabled")) uapsd=(v); \
    else { assert(!strcmp(k,"mld_link_id")); ++n_id; link=(v); } \
} while(0)
#define blobmsg_add_u8(b,k,v) do { if (!strcmp(k,"cac_active")) cac_active=(v); else { assert(!strcmp(k,"mld_sta")); ++n_client; is_mld=(v); } } while(0)
#define ap_sta_is_mld(h,s) ((h)->conf->mld_ap && (s)->mld)
#define blobmsg_parse(policy,n,tb,...) memcpy((tb),params,(n)*sizeof(*params))
#define hwaddr_aton(...) 0
#define blobmsg_get_u32(x) ((x)->val)
#define blobmsg_get_bool(x) (!!(x)->val)
#define hostapd_bss_tr_send(h,a,im,ab,lr,tm,v,t,n,mbo,r,p,d)     (imminent=(im),abridged_out=(ab),timer=(tm),reason=(r),pref=(mbo)?(p):0,delay=(d),0)
'''

MAIN = r'''
int main(void) {
    struct config cfg={.iface="fixture0",.bssid="configured"};
    struct driver driver={.name="test"};
    struct hostapd_iface low={.state="ENABLED"};
    struct hostapd_data a={.conf=&cfg,.driver=&driver,.iface=&low};
    struct sta_info sta={0};
    failures=1;
    hostapd_ubus_add_bss(&a);
    assert(errors==1 && !a.ubus.obj.name && !a.ubus.obj.id && !ctx_ref);
    hostapd_ubus_free_bss(&a);
    assert(!removed && !freed);
    failures=0;
    hostapd_ubus_add_bss(&a);
    hostapd_ubus_add_bss(&a);
    assert(!strcmp(a.ubus.obj.name,"hostapd.fixture0") && ctx_ref==1 && calls==2);
    status(&a); client(&a,&sta);
    assert(n_addr==1 && !strcmp(bssid,"configured") && !n_if && !n_id && !n_client);
    assert(!n_stats && !n_setup);
    struct ubus_context foreign={0};
    hostapd_ubus_connection_lost(&foreign);
    assert(!pending.fn);
    hostapd_ubus_connection_lost(ctx);
    struct pending_event first=pending;
    hostapd_ubus_connection_lost(ctx);
    assert(pending.fn && first.token!=pending.token);
    first.fn(first.data,first.token);
    assert(!reconnects && pending.fn);
    retry=1;
    fire_event();
    assert(reconnects==1 && pending.fn && !attached);
    retry=0;
    fire_event();
    assert(reconnects==2 && !pending.fn && attached==1);
    hostapd_ubus_connection_lost(ctx);
    struct pending_event stale=pending;
    hostapd_ubus_free_bss(&a);
    assert(!pending.fn);
    stale.fn(stale.data,stale.token);
    assert(!pending.fn && reconnects==2);
    hostapd_ubus_free_bss(&a);
    assert(!ctx_ref && !ctx && removed==1 && freed==1);
    cfg.mesh=1;
    hostapd_ubus_add_bss(&a);
    assert(!ctx_ref && !a.ubus.obj.name);
    cfg.mesh=0;
#ifdef CONFIG_IEEE80211BE
    cfg.mld_ap=true; cfg.dtim_period=1; cfg.wmm_uapsd=0;
    struct hostapd_iface high={.state="DFS",.cac_started=true};
    struct hostapd_data b={.conf=&cfg,.driver=&driver,.iface=&high,.mld_link_id=1,.own_addr="second"};
    a.own_addr="first";
    hostapd_ubus_add_bss(&b);
    assert(stale.data==ctx); /* deliberate address reuse */
    hostapd_ubus_connection_lost(ctx);
    stale.fn(stale.data,stale.token);
    assert(pending.fn && reconnects==2 && attached==1);
    fire_event();
    assert(!pending.fn && reconnects==3 && attached==2);
    failures=1;
    hostapd_ubus_add_bss(&a);
    assert(ctx_ref==1 && b.ubus.obj.id && !a.ubus.obj.name);
    failures=0;
    hostapd_ubus_add_bss(&a);
    assert(ctx_ref==2);
    assert(!strcmp(a.ubus.obj.name,"hostapd.fixture0"));
    assert(!strcmp(b.ubus.obj.name,"hostapd.fixture0.link1"));
    a.mlo_probe.steered=12; a.mlo_probe.fallback_admit=7;
    /* Retired steering counters must not leak back into either link status. */
    status(&a); assert(!n_stats && !steered && !fallback);
    assert(!link && !strcmp(ifname,cfg.iface) && !strcmp(bssid,"first"));
    assert(!strcmp(ap_state,"ENABLED") && !cac_active && dtim==1 && !uapsd);
    cfg.dtim_period=3; cfg.wmm_uapsd=1;
    status(&b); assert(link==1 && !strcmp(ifname,cfg.iface) && !strcmp(bssid,"second"));
    assert(!strcmp(ap_state,"DFS") && cac_active && dtim==3 && uapsd==1);
    assert(n_addr==3 && n_if==2 && n_id==2);
    assert(!n_stats && !steered && !fallback);
    client(&a,&sta); assert(!is_mld && !n_setup);
    sta.mld=true; sta.mld_assoc_link_id=1;
    client(&b,&sta); assert(is_mld && n_client==2);
    assert(n_setup==1 && setup==1);
    sta.mld=false;
    high.state="ENABLED"; high.cac_started=false;
    status(&b); client(&b,&sta);
    assert(link==1 && !strcmp(ap_state,"ENABLED") && !cac_active && !is_mld);
    hostapd_ubus_connection_lost(ctx);
    b.ubus.obj.id=0; /* reconnect lost ID while name and reference remain */
    hostapd_ubus_free_bss(&b);
    assert(ctx_ref==1 && ctx && removed==1 && pending.fn);
    hostapd_ubus_free_bss(&a);
    assert(!ctx_ref && !ctx && removed==2 && freed==2 && !pending.fn);
    b.mld_link_id=12;
    hostapd_ubus_add_bss(&b);
    assert(!strcmp(b.ubus.obj.name,"hostapd.fixture0.link12"));
    hostapd_ubus_connection_lost(ctx);
    retry=2; /* connection lost again from within the reconnect call */
    fire_event();
    assert(reconnects==4 && attached==2 && pending.fn);
    retry=0;
    fire_event();
    assert(reconnects==5 && attached==3 && !pending.fn);
    hostapd_ubus_free_bss(&b);
    assert(!ctx_ref);
#endif
#ifdef CONFIG_IEEE80211BE
    /* Driver order is not link order: link 1 can complete CAC first. */
    struct hostapd_mld mld={.fbss=&b};
    a.mld=b.mld=&mld; b.mld_link_id=1;
    hostapd_ubus_add_bss(&b);
    struct hostapd_ubus_mld *shared=hostapd_ubus_mld_get(&mld);
    assert(shared && ctx_ref==2);
    assert(!strcmp(shared->ubus.obj.name,"hostapd.fixture0"));
    assert(!strcmp(b.ubus.obj.name,"hostapd.fixture0.link1"));
    assert(get_hapd_from_object(&b.ubus.obj)==&b);
    hostapd_ubus_add_bss(&a);
    hostapd_ubus_add_bss(&a);
    assert(ctx_ref==2 && get_hapd_from_object(&shared->ubus.obj)==&a);
    hostapd_ubus_free_bss(&a);
    assert(ctx_ref==2 && get_hapd_from_object(&shared->ubus.obj)==&b);
    hostapd_ubus_free_bss(&b);
    assert(!ctx_ref && !ctx && !ubus_mlds.next);
    a.mld=b.mld=NULL;
#endif
    /* The new upstream pending queue retains one ref across ubusd downtime. */
    context.sock.eof=true; failures=1;
    hostapd_ubus_add_bss(&a);
    assert(queued==&a.ubus && ctx_ref==1 && !a.ubus.obj.id);
    hostapd_ubus_add_bss(&a);
    assert(ctx_ref==1);
    context.sock.eof=false; failures=0;
    hostapd_ubus_pending_flush();
    assert(!queued && ctx_ref==1 && a.ubus.obj.id);
    hostapd_ubus_free_bss(&a);
    assert(!ctx && !ctx_ref);
    struct blob_attr one={1}, pref_arg={255};
    params[BSS_TR_ADDR]=&one;
    assert(hostapd_bss_transition_request(NULL,&a.ubus.obj,NULL,NULL,NULL)==0);
    assert(!imminent && !timer && !abridged_out && !reason && !pref && !delay);
#ifdef CONFIG_MBO
    params[BSS_TR_MBO_REASON]=&one;
    params[BSS_TR_CELL_PREF]=&pref_arg;
    assert(hostapd_bss_transition_request(NULL,&a.ubus.obj,NULL,NULL,NULL)==0);
    assert(reason==1 && pref==255 && !delay && !imminent);
#endif
    return 0;
}
'''


class HostapdUbus(unittest.TestCase):
    def test_ubus(self):
        source = UBUS.read_text()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(source.count('"mld_sta"'),1)
            self.assertEqual(source.count('"mld_link_id"'),1)
            (root/'mock.c').write_text(PRELUDE+parts(source)+MAIN)
            for be in (False,True):
                for mbo in (False,True):
                    with self.subTest(be=be,mbo=mbo):
                        flags = ['-DCONFIG_IEEE80211BE'] if be else []
                        if mbo:
                            flags.append('-DCONFIG_MBO')
                        subprocess.run(['cc','-std=c11','-O2','-Werror=implicit-function-declaration',
                                        *flags,'mock.c','-o','mock'],cwd=root,check=True,
                                       env=dict(os.environ,TMPDIR=directory))
                        subprocess.run([root/'mock'],check=True,cwd=root)


if __name__ == '__main__':
    unittest.main()
