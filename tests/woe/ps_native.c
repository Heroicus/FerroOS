// SPDX-License-Identifier: GPL-2.0-only
// The native queue path has no private holding FIFO, page pool or pressure
// worker. Exercise the active mac80211 sampling/airtime helpers on the actual
// queue objects instead. The Python runner supplies those helpers from mac80211.
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    assert(argc == 2);
    const char *name = argv[1];
    struct ieee80211_local local = {
        .hw = {NL80211_EXT_FEATURE_AQL}, .aql_threshold = 8000, .aql_txq_limit_bc = 100,
    };
    struct sta_info a = {0}, b = {0};
    struct txq_info q[IEEE80211_NUM_TIDS + 1] = {0};
    for (unsigned i = 0; i <= IEEE80211_NUM_TIDS; i++) {
        a.sta.txq[i] = &q[i].txq;
        q[i].txq = (struct ieee80211_txq){.sta=&a.sta, .tid=i, .ac=i%4};
    }
    for (unsigned i = 0; i < IEEE80211_NUM_ACS; i++) {
        a.airtime[i].aql_limit_low = 5000;
        a.airtime[i].aql_limit_high = 12000;
        a.airtime[i].aql_tx_pending = 1500;
        b.airtime[i] = a.airtime[i];
    }
    if (!strcmp(name, "normal")) {
        struct txq_info other = {.tin.backlog_packets=9};
        b.sta.txq[0] = &other.txq;
        for (unsigned i = 0; i < 16; i++) {
            q[i].tin.backlog_packets = i;
            q[i].frags.qlen = 2;
        }
        struct txq_info saved[17];
        memcpy(saved, q, sizeof(q));
        assert(ieee80211_sta_ps_backlog(&a.sta) == 152);
        assert(ieee80211_sta_ps_backlog(&b.sta) == 9);
        assert(!memcmp(saved, q, sizeof(q)));
    } else if (!strcmp(name, "rearm")) {
        for (unsigned i = 0; i < 16; i++) {
            assert(!ieee80211_sta_ps_backlog(&a.sta));
            q[i].frags.qlen++;
            assert(ieee80211_sta_ps_backlog(&a.sta) == 1);
            q[i].frags.qlen--;
            assert(!ieee80211_sta_ps_backlog(&a.sta));
        }
    } else if (!strcmp(name, "controls")) {
        ieee80211_sta_ps_aql_limit(&a.sta, 1);
        q[16].tin.backlog_packets = 500;
        assert(!ieee80211_sta_ps_backlog(&a.sta));
        assert(ieee80211_txq_airtime_check(&local.hw, &q[16].txq));
        assert(!ieee80211_txq_aql_pending(&local.hw, &q[16].txq));
        assert(!ieee80211_txq_airtime_check(&local.hw, &q[0].txq));
        aql_disable = true;
        assert(ieee80211_txq_airtime_check(&local.hw, &q[0].txq));
        assert(ieee80211_txq_aql_pending(&local.hw, &q[0].txq) == 1500);
    } else if (!strcmp(name, "draining")) {
        q[0].tin.backlog_packets = 12;
        q[0].frags.qlen = 4;
        for (unsigned n = 16; n; n--) {
            ieee80211_sta_ps_aql_limit(&a.sta, n & 1 ? 0 : 1500);
            assert(ieee80211_sta_ps_backlog(&a.sta) == n);
            assert(ieee80211_txq_airtime_check(&local.hw, &q[0].txq) == !!(n & 1));
            if (n > 4) q[0].tin.backlog_packets--; else q[0].frags.qlen--;
        }
    } else if (!strcmp(name, "limits")) {
        struct ieee80211_txq peer = {.sta=&b.sta};
        ieee80211_sta_ps_aql_limit(&a.sta, 1500);
        for (unsigned i = 0; i < 16; i++) {
            peer.ac = i % 4;
            assert(!ieee80211_txq_airtime_check(&local.hw, &q[i].txq));
            assert(ieee80211_txq_airtime_check(&local.hw, &peer));
        }
    } else if (!strcmp(name, "small")) {
        // No private allocation or per-radio shadow queue, even for a large backlog.
        q[15].tin.backlog_packets = 1U << (PAGE_SHIFT + 2);
        assert(ieee80211_sta_ps_backlog(&a.sta) == (1U << (PAGE_SHIFT + 2)));
        assert(!ieee80211_sta_ps_backlog(&b.sta));
        assert(ieee80211_txq_airtime_check(&local.hw, &q[15].txq));
    } else if (!strcmp(name, "pressure")) {
        local.aql_total_pending_airtime = local.aql_threshold;
        a.airtime[0].aql_tx_pending = 5000;
        assert(!ieee80211_txq_airtime_check(&local.hw, &q[0].txq));
        assert(ieee80211_txq_airtime_check(&local.hw, &q[1].txq));
        a.airtime[0].aql_tx_pending = 0;
        assert(ieee80211_txq_airtime_check(&local.hw, &q[0].txq));
        assert(!ieee80211_txq_aql_pending(&local.hw, &q[0].txq));
    } else if (!strcmp(name, "cache")) {
        ieee80211_sta_ps_aql_limit(&a.sta, UINT32_MAX);
        a.airtime[0].aql_tx_pending = UINT32_MAX;
        assert(!ieee80211_txq_airtime_check(&local.hw, &q[0].txq));
        a.airtime[0].aql_tx_pending = 0;
        assert(ieee80211_txq_airtime_check(&local.hw, &q[0].txq));
        assert(a.airtime[0].aql_limit_high == 12000 && !b.ps_aql_limit);
    } else if (!strcmp(name, "sampling")) {
        a.airtime[0].aql_tx_pending = 6000;
        for (unsigned i = 0; i < 40; i++) {
            local.aql_total_pending_airtime = 7999 + (i & 1);
            assert(ieee80211_txq_airtime_check(&local.hw, &q[0].txq) == !(i & 1));
        }
    } else if (!strcmp(name, "disconnect")) {
        q[1].frags.qlen = 123;
        q[12].tin.backlog_packets = 7;
        a.sta.txq[1] = NULL;
        assert(ieee80211_sta_ps_backlog(&a.sta) == 7);
        a.sta.txq[12] = NULL;
        assert(!ieee80211_sta_ps_backlog(&a.sta));
        assert(q[1].frags.qlen == 123 && q[12].tin.backlog_packets == 7);
    } else if (!strcmp(name, "expiry")) {
        for (unsigned i = 0; i < 16; i++) {
            q[i].tin.backlog_packets = 16;
            q[i].frags.qlen = 8;
        }
        assert(ieee80211_sta_ps_backlog(&a.sta) == 384);
        for (unsigned i = 0; i < 16; i++) {
            a.sta.txq[i] = NULL;
            assert(ieee80211_sta_ps_backlog(&a.sta) == 24 * (15-i));
        }
    } else {
        return 2;
    }
    printf("PASS %s (native AQL)\n", name);
    return 0;
}
