/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __MT7996_ZTE_WOE_H
#define __MT7996_ZTE_WOE_H

struct mt76_wcid;
struct mt7996_dev;
struct mt7996_phy;
struct mt7996_sta;
struct mt7996_sta_link;
struct ieee80211_vif;
struct ieee80211_sta;
struct napi_struct;
struct rate_info;
struct seq_file;

#ifdef CONFIG_MT7996_ZTE_WOE

const char *mt7996_zte_woe_status(struct mt7996_dev *dev, struct ieee80211_sta *sta,
				   u8 *id, u16 *wcid);
void mt7996_zte_woe_ps_loss(struct mt7996_dev *dev, struct mt7996_sta_link *link);
void mt7996_zte_woe_ps_loss_pair(struct mt7996_dev *dev,
				 struct mt7996_sta_link *link,
				 u32 hw_free, u32 host_free, u32 r16_headers);
void mt7996_zte_woe_ps_event(struct mt7996_dev *dev,
			     struct mt7996_sta_link *link, bool asleep);
bool mt7996_zte_woe_rx_pm_event(struct mt7996_dev *dev,
				struct mt7996_sta_link *link, u8 pm,
				u64 obs_ts_us);
bool mt7996_zte_woe_ps_sync_event(struct mt7996_dev *dev,
				  struct mt7996_sta_link *link, bool asleep,
				  u64 sync_ts_us);
void mt7996_zte_woe_ps_clean_tx_ack(struct mt7996_dev *dev,
				    struct mt7996_sta_link *link,
				    u64 now_us);
u8 mt7996_zte_woe_select_tx_link(struct mt7996_dev *dev,
				 struct ieee80211_vif *vif,
				 struct ieee80211_sta *sta,
				 struct mt7996_sta *msta, u64 now_us);

void mt7996_zte_woe_reconcile(struct mt7996_dev *dev,
			      struct ieee80211_vif *vif, struct ieee80211_sta *sta);
void mt7996_zte_woe_init(struct mt7996_dev *dev);
bool mt7996_zte_woe_mlo_target(struct ieee80211_sta *sta);
void mt7996_zte_woe_attach_queues(struct mt7996_dev *dev,
				  struct mt7996_phy *phy2);
void mt7996_zte_woe_quiesce(struct mt7996_dev *dev, bool probe_failed);
void mt7996_zte_woe_exit(struct mt7996_dev *dev);

bool mt7996_zte_woe_tx_free_collect(struct mt7996_dev *dev, u16 token_id,
				   struct mt76_wcid *wcid);
bool mt7996_zte_woe_should_poll_sta(struct mt7996_dev *dev, u16 idx);
void mt7996_zte_woe_check_tx_ba(struct mt7996_dev *dev,
				struct mt76_wcid *wcid, u8 tid);
void mt7996_zte_mld5_unpin(struct ieee80211_vif *vif, const u8 *bssid,
			    u8 bss_idx);
void mt7996_zte_woe_vif_update(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif,
			       u8 bss_idx, u8 band_idx,
			       const u8 *bssid, bool valid);
void mt7996_zte_woe_vif_remove(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif, u8 band_idx);
int mt7996_zte_woe_sta_update(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif,
			       struct ieee80211_sta *sta, bool valid);
void mt7996_zte_woe_ser_enter(struct mt7996_dev *dev);
void mt7996_zte_woe_ser_begin(struct mt7996_dev *dev);
bool mt7996_zte_woe_ser_reset(struct mt7996_dev *dev);
void mt7996_zte_woe_ser_resume(struct mt7996_dev *dev, bool recovered);

bool mt7996_zte_woe_rx_use_emi(struct mt7996_dev *dev);
bool mt7996_zte_woe_rx_enabled(struct mt7996_dev *dev);
bool mt7996_zte_woe_rx_start(struct mt7996_dev *dev);
int mt7996_zte_woe_rxdmad_c_poll(struct napi_struct *napi, int budget);
void mt7996_zte_woe_rx_ser_drain(struct mt7996_dev *dev, bool force);
void mt7996_zte_woe_rx_ser_part2(struct mt7996_dev *dev);
void mt7996_zte_woe_rx_cleanup(struct mt7996_dev *dev);
void mt7996_zte_woe_sta_ta_clear(struct mt7996_dev *dev,
				 struct ieee80211_sta *sta);
void mt7996_zte_woe_sta_ta_sync(struct mt7996_dev *dev,
				struct ieee80211_sta *sta);
bool mt7996_zte_woe_sta_hw_active(struct mt7996_dev *dev, const u8 *mac,
				  unsigned long max_age_jiffies);
bool mt7996_zte_woe_sta_get_hw_stats(struct mt7996_dev *dev, const u8 *mac,
				     u64 *rx_pkts, u64 *rx_bytes,
				     u64 *tx_pkts, u64 *tx_bytes);
void mt7996_zte_woe_rx_debugfs_show(struct mt7996_dev *dev,
				    struct seq_file *s);
void mt7996_zte_woe_get_red_tokens(struct mt7996_dev *dev,
				   u16 hw_tkn[4], u16 *sw_tkn);

#else

static inline const char *mt7996_zte_woe_status(struct mt7996_dev *dev,
					       struct ieee80211_sta *sta, u8 *id, u16 *wcid)
{
	return "disabled";
}

static inline void mt7996_zte_woe_ps_loss(struct mt7996_dev *dev,
					   struct mt7996_sta_link *link)
{
}

static inline void mt7996_zte_woe_ps_loss_pair(struct mt7996_dev *dev,
					       struct mt7996_sta_link *link,
					       u32 hw_free, u32 host_free,
					       u32 r16_headers)
{
}

static inline void mt7996_zte_woe_ps_event(struct mt7996_dev *dev,
					   struct mt7996_sta_link *link,
					   bool asleep)
{
}

static inline bool mt7996_zte_woe_rx_pm_event(struct mt7996_dev *dev,
					      struct mt7996_sta_link *link,
					      u8 pm, u64 obs_ts_us)
{
	return true;
}

static inline bool mt7996_zte_woe_ps_sync_event(struct mt7996_dev *dev,
						struct mt7996_sta_link *link,
						bool asleep, u64 sync_ts_us)
{
	return false;
}

static inline void mt7996_zte_woe_ps_clean_tx_ack(struct mt7996_dev *dev,
						  struct mt7996_sta_link *link,
						  u64 now_us)
{
}

static inline u8 mt7996_zte_woe_select_tx_link(struct mt7996_dev *dev,
					       struct ieee80211_vif *vif,
					       struct ieee80211_sta *sta,
					       struct mt7996_sta *msta,
					       u64 now_us)
{
	return 0;
}

static inline void mt7996_zte_woe_reconcile(struct mt7996_dev *dev,
			      struct ieee80211_vif *vif, struct ieee80211_sta *sta)
{
}
static inline void mt7996_zte_woe_init(struct mt7996_dev *dev) { (void)dev; }
static inline bool mt7996_zte_woe_mlo_target(struct ieee80211_sta *sta)
{
	return false;
}
static inline void mt7996_zte_woe_attach_queues(struct mt7996_dev *dev,
						struct mt7996_phy *phy2)
{
	(void)dev;
	(void)phy2;
}
static inline void mt7996_zte_woe_quiesce(struct mt7996_dev *dev, bool probe_failed) { }
static inline void mt7996_zte_woe_exit(struct mt7996_dev *dev) { (void)dev; }
static inline bool
mt7996_zte_woe_tx_free_collect(struct mt7996_dev *dev, u16 token_id,
				   struct mt76_wcid *wcid)
{
	(void)dev;
	(void)token_id;
	(void)wcid;
	return false;
}
static inline bool
mt7996_zte_woe_should_poll_sta(struct mt7996_dev *dev, u16 idx)
{
	(void)dev;
	(void)idx;
	return true;
}
static inline void
mt7996_zte_woe_check_tx_ba(struct mt7996_dev *dev,
			   struct mt76_wcid *wcid, u8 tid)
{
	(void)dev;
	(void)wcid;
	(void)tid;
}
static inline void mt7996_zte_mld5_unpin(struct ieee80211_vif *vif,
					  const u8 *bssid, u8 bss_idx)
{
}
static inline void mt7996_zte_woe_vif_update(struct mt7996_dev *dev,
					     struct ieee80211_vif *vif,
					     u8 bss_idx, u8 band_idx,
					     const u8 *bssid, bool valid)
{
	(void)dev;
	(void)vif;
	(void)bss_idx;
	(void)band_idx;
	(void)bssid;
	(void)valid;
}
static inline void mt7996_zte_woe_vif_remove(struct mt7996_dev *dev,
					     struct ieee80211_vif *vif,
					     u8 band_idx)
{
	(void)dev;
	(void)vif;
	(void)band_idx;
}
static inline int mt7996_zte_woe_sta_update(struct mt7996_dev *dev,
					     struct ieee80211_vif *vif,
					     struct ieee80211_sta *sta, bool valid)
{
	return -EOPNOTSUPP;
}
static inline void mt7996_zte_woe_ser_enter(struct mt7996_dev *dev) { (void)dev; }
static inline void mt7996_zte_woe_ser_begin(struct mt7996_dev *dev) { (void)dev; }
static inline bool mt7996_zte_woe_ser_reset(struct mt7996_dev *dev)
{
	(void)dev;
	return false;
}
static inline void mt7996_zte_woe_ser_resume(struct mt7996_dev *dev,
					     bool recovered)
{
	(void)dev;
	(void)recovered;
}
static inline bool mt7996_zte_woe_rx_use_emi(struct mt7996_dev *dev)
{
	(void)dev;
	return false;
}
static inline bool mt7996_zte_woe_rx_enabled(struct mt7996_dev *dev)
{
	(void)dev;
	return false;
}
static inline bool mt7996_zte_woe_rx_start(struct mt7996_dev *dev)
{
	(void)dev;
	return false;
}
static inline int mt7996_zte_woe_rxdmad_c_poll(struct napi_struct *napi,
					       int budget)
{
	(void)napi;
	(void)budget;
	return 0;
}
static inline void mt7996_zte_woe_rx_ser_drain(struct mt7996_dev *dev,
					       bool force)
{
	(void)dev;
	(void)force;
}
static inline void mt7996_zte_woe_rx_ser_part2(struct mt7996_dev *dev)
{
	(void)dev;
}
static inline void mt7996_zte_woe_rx_cleanup(struct mt7996_dev *dev)
{
	(void)dev;
}
static inline void mt7996_zte_woe_sta_ta_clear(struct mt7996_dev *dev,
					       struct ieee80211_sta *sta)
{
	(void)dev;
	(void)sta;
}
static inline void mt7996_zte_woe_sta_ta_sync(struct mt7996_dev *dev,
					      struct ieee80211_sta *sta)
{
	(void)dev;
	(void)sta;
}
static inline bool mt7996_zte_woe_sta_hw_active(struct mt7996_dev *dev,
						const u8 *mac,
						unsigned long max_age_jiffies)
{
	(void)dev;
	(void)mac;
	(void)max_age_jiffies;
	return false;
}
static inline bool mt7996_zte_woe_sta_get_hw_stats(struct mt7996_dev *dev,
						   const u8 *mac,
						   u64 *rx_pkts, u64 *rx_bytes,
						   u64 *tx_pkts, u64 *tx_bytes)
{
	(void)dev;
	(void)mac;
	(void)rx_pkts;
	(void)rx_bytes;
	(void)tx_pkts;
	(void)tx_bytes;
	return false;
}
static inline void mt7996_zte_woe_rx_debugfs_show(struct mt7996_dev *dev,
						  struct seq_file *s)
{
	(void)dev;
	(void)s;
}
static inline void mt7996_zte_woe_get_red_tokens(struct mt7996_dev *dev,
						 u16 hw_tkn[4], u16 *sw_tkn)
{
	(void)dev;
	hw_tkn[0] = 0x4000;
	hw_tkn[1] = 0x4000;
	hw_tkn[2] = 0x4000;
	hw_tkn[3] = 0x2000;
	*sw_tkn = 0x2000;
}

#endif /* CONFIG_MT7996_ZTE_WOE */
#endif /* __MT7996_ZTE_WOE_H */
