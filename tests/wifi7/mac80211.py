#!/usr/bin/env python3
"""Run the backport's queue accounting and link reporting branches with host stubs."""
from pathlib import Path
import subprocess
import tempfile
import unittest

SUBSYS = Path(__file__).resolve().parents[2] / 'package/kernel/mac80211/patches/subsys'


def hunk(number, file, marker):
    """Select a post-image hunk by filename and context, including unchanged lines."""
    patch, = SUBSYS.glob(f'{number}-*.patch')
    part = patch.read_text().split(f'+++ b/net/mac80211/{file}\n', 1)[1].split('\n--- ', 1)[0]
    match, = (h for h in part.split('\n@@ ') if marker in h)
    return '\n'.join(line[1:] for line in match.splitlines()[1:] if line[:1] in (' ', '+'))


def compile_run(program):
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / 'check'
        subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-o', binary, '-x', 'c', '-'],
                       input=program, text=True, check=True, cwd=tmp)
        subprocess.run([binary], check=True, cwd=tmp)


def postimage(number, filename):
    patch, = SUBSYS.glob(f'{number}-*.patch')
    part = patch.read_text().split(f'+++ b/{filename}\n', 1)[1].split('\n--- ', 1)[0]
    return '\n'.join(line[1:] for line in part.splitlines() if line[:1] in (' ', '+'))


class Mac80211(unittest.TestCase):
    def test_mld_rate_sources_and_station_airtime(self):
        # In 7.2 the two sides of the accounting contract are separate patches:
        # mac80211 removes the overlap before cfg80211 sums the link samples.
        cfg = postimage(414, 'net/wireless/nl80211.c')
        mac = postimage(507, 'net/mac80211/sta_info.c')
        init = next(l for l in cfg.splitlines() if 'u32 txrate_inactive_time' in l)
        rates = cfg[cfg.index('/* Update MLO rates'):]
        subtract = mac[mac.index('static void sta_sinfo_link_durations_subtract'):mac.index('void sta_set_sinfo(')]
        self.assertIn('sta_sinfo_link_durations_subtract(sinfo, tx_duration_own,', mac)
        compile_run(r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef uint64_t u64;
typedef uint32_t u32;
#define U32_MAX UINT32_MAX
#define min(a,b) ((a)<(b)?(a):(b))
#define for_each_valid_link(s,i) for ((i)=0; (i)<3; (i)++) if ((s)->valid_links & (1U << (i)))
#define BIT_ULL(x) (1ULL << (x))
enum { NL80211_STA_INFO_TX_BITRATE=2, NL80211_STA_INFO_RX_BITRATE,
       NL80211_STA_INFO_TX_DURATION=33, NL80211_STA_INFO_RX_DURATION };
#define RX BIT_ULL(NL80211_STA_INFO_RX_BITRATE)
#define TX BIT_ULL(NL80211_STA_INFO_TX_BITRATE)
#define TXTIME BIT_ULL(NL80211_STA_INFO_TX_DURATION)
#define RXTIME BIT_ULL(NL80211_STA_INFO_RX_DURATION)
#define FIELDS u64 filled, tx_duration, rx_duration; u32 inactive_time, txrate, rxrate
struct link_station_info { FIELDS; };
struct station_info { FIELDS; unsigned valid_links; struct link_station_info *links[3]; };
@SUBTRACT@
static void aggregate(struct station_info *sinfo) {
    @INIT@
    int i;
    for_each_valid_link(sinfo,i) {
        struct link_station_info *link_sinfo=sinfo->links[i];
        @RATES@
        } /* last RX duration hunk ends before the closing brace */
    }
}
int main(void) {
    struct link_station_info a={.filled=TX|RX|TXTIME|RXTIME,.inactive_time=10460,
        .txrate=60,.rxrate=1720,.tx_duration=600,.rx_duration=7};
    struct link_station_info b={.filled=a.filled,.inactive_time=40,
        .txrate=12009,.rxrate=9608,.tx_duration=200,.rx_duration=2};
    struct station_info out={.filled=TXTIME|RXTIME,.tx_duration=960,.rx_duration=9,
        .valid_links=5,.links={&a,NULL,&b}};
    sta_sinfo_link_durations_subtract(&out,true,true);
    assert(out.tx_duration==160 && !out.rx_duration);
    aggregate(&out);
    assert(out.txrate==12009 && out.rxrate==9608 && out.filled==a.filled);
    assert(out.tx_duration==960 && out.rx_duration==9);
    /* Clamp the overlapping part, never wrap; do not subtract driver totals. */
    out.tx_duration=1;
    sta_sinfo_link_durations_subtract(&out,true,false);
    assert(!out.tx_duration && out.rx_duration==9);
    out.valid_links=0;
    sta_sinfo_link_durations_subtract(&out,true,true);
    assert(out.rx_duration==9);
    /* This is freshness, not max rate. Each direction has its own timer. */
    a.inactive_time=1;
    out=(struct station_info){.valid_links=5,.links={&b,NULL,&a}};
    aggregate(&out);
    assert(out.txrate==60 && out.rxrate==1720 && out.tx_duration==800 && out.rx_duration==9);
    a.filled=RX;
    out=(struct station_info){.valid_links=3,.links={&a,&b}};
    aggregate(&out);
    assert(out.txrate==12009 && out.rxrate==1720);
    a.filled=TX|RX;
    a.inactive_time=b.inactive_time;
    out=(struct station_info){.valid_links=3,.links={&a,&b}};
    aggregate(&out);
    assert(out.txrate==12009 && out.rxrate==9608); /* <= selects last reported tie */
    a.filled=0;
    out=(struct station_info){.filled=TX,.txrate=42,.valid_links=1,.links={&a}};
    aggregate(&out);
    assert(out.txrate==42 && out.filled==TX);
}
""".replace('@SUBTRACT@', subtract).replace('@INIT@', init).replace('@RATES@', rates))

    def test_airtime_follows_txq_on_both_completion_paths(self):
        tx = hunk(320, 'tx.c', 'encap_out:')
        charge = tx[tx.index('info->tx_time_mc ='):tx.index('info->tx_time_mc);') + len('info->tx_time_mc);')]
        returns = []
        for marker in ('static void ieee80211_report_used_skb', 'void ieee80211_tx_status_ext'):
            status = hunk(320, 'status.c', marker)
            start = status.index('bool mcast') if 'bool mcast' in status else status.index('ieee80211_sta_update')
            returns.append(status[start:status.index(');', status.index('ieee80211_sta_update')) + 2])
        compile_run(r'''
#include <stdbool.h>
#include <assert.h>
#define IEEE80211_SKB_CB(s) (info)
#define skb_get_queue_mapping(s) ((s)->ac)
#define skb_set_queue_mapping(s,n) ((s)->ac = (n))
static int pending[5], charges, returns;
static void ieee80211_sta_update_pending_airtime(int local, int sta, int ac, int t, bool done, bool mc) {
    (void)local;
    (void)sta;
    assert(ac >= 0 && ac < 4);
    if (done) returns++; else charges++;
    pending[mc ? 4 : ac] += done ? -t : t;
}
/* tx_dequeue() zeroes tx and resolves tx.sta from txq->sta. Completion
 * may have a different STA lookup result; the stored MC bit must win. */
static void cycle(int q, int prior, int peer, int completion, int path) {
    struct { int sta, ac; } tx = {peer, 0}, queue = {peer, q}, *txq = &queue;
    struct { bool tx_time_mc; } cb = {peer != 0}, *info = &cb;
    struct { int ac; } packet = {prior}, *skb = &packet;
    int local = 0, sta = completion, airtime = 16, tx_time_est = 16;
    charges=returns=0;
    for (int i=0;i<5;i++) pending[i]=0;
    @CHARGE@
    assert(info->tx_time_mc == !peer);
    assert(pending[peer ? q : 4] == 16);
    if (path) { @RETURN0@ } else { @RETURN1@ }
    assert(charges==1 && returns==1);
    /* 7.2 charges the TXQ AC and completes the SKB AC. Check the two
     * independently, including deliberately mismatched input mappings.
     * A real per-AC balance requires them to agree for unicast. */
    for (int i=0;i<5;i++) {
        int charged = peer ? q : 4;
        int returned = peer ? skb_get_queue_mapping(skb) : 4;
        assert(pending[i] == 16 * ((i == charged) - (i == returned)));
        if (!peer || prior == q) assert(pending[i] == 0);
    }
}
int main(void) {
    for (int q = 0; q < 4; q++)
        for (int prior = 0; prior < 4; prior++)
            for (int flags = 0; flags < 8; flags++)
                cycle(q, prior, flags & 1, flags & 2, flags & 4);
}
'''.replace('@CHARGE@', charge).replace('@RETURN0@', returns[0]).replace('@RETURN1@', returns[1]))

    def test_non_mld_station_reports_link_without_mld_address(self):
        # 7.2 fills these fields in sta_set_sinfo() itself. Check both wire
        # paths, including legacy, missing and explicit MLD address cases.
        post = postimage(415, 'net/wireless/nl80211.c')
        self.assertIn('nl80211_put_sta_mlo_params(msg, sinfo)', post)
        self.assertIn('nl80211_put_sta_mlo_params(skb, &ctx->sinfo)', post)
        branch = post[post.index('static int nl80211_put_sta_mlo_params('):post.index('static int nl80211_send_station(')]
        compile_run(r"""
#include <assert.h>
#include <stdbool.h>
#include <errno.h>
#define ETH_ALEN 6
enum { NL80211_ATTR_MLO_LINK_ID, NL80211_ATTR_MLD_ADDR };
struct sk_buff { unsigned count, id, addr, fail; };
struct station_info { bool mlo_params_valid; unsigned assoc_link_id, mld_addr; };
#define is_zero_ether_addr(a) (!(a))
static int nla_put_u8(struct sk_buff *m, int k, unsigned v) {
    assert(k==NL80211_ATTR_MLO_LINK_ID); m->id=v; return ++m->count==m->fail;
}
static int nla_put(struct sk_buff *m, int k, int n, unsigned v) {
    assert(k==NL80211_ATTR_MLD_ADDR && n==6); m->addr=v; return ++m->count==m->fail;
}
@REPORT@
int main(void) {
    struct station_info info={0};
    struct sk_buff msg={0};
    assert(!nl80211_put_sta_mlo_params(&msg,&info) && !msg.count);
    for (unsigned link=0;link<2;link++) for (unsigned mlo=0;mlo<2;mlo++) {
        info=(struct station_info){true,link,mlo ? 42U : 0U};
        msg=(struct sk_buff){0};
        assert(!nl80211_put_sta_mlo_params(&msg,&info));
        assert(msg.count==1+mlo && msg.id==link && msg.addr==info.mld_addr);
        for (unsigned fail=1;fail<=1+mlo;fail++) {
            msg=(struct sk_buff){.fail=fail};
            assert(nl80211_put_sta_mlo_params(&msg,&info)==-EMSGSIZE);
        }
    }
}
""".replace('@REPORT@', branch))


if __name__ == '__main__':
    unittest.main()
