// SPDX-License-Identifier: GPL-2.0-only
/*
 * G100S/G100P 5 GHz MRU thin C glue delegating policy state, 64-BSS mask,
 * SER replay, and 16-byte PP_EN_CTRL MCU encoding to `ferro-wifi-kcore`.
 */
#include <linux/debugfs.h>
#include <linux/moduleparam.h>
#include <linux/of.h>
#include "mt7996.h"
#include "mcu.h"
#include "ferro_wifi_kcore.h"

static int mru_boot = -1;
module_param_named(zte_mru, mru_boot, int, 0444);
MODULE_PARM_DESC(zte_mru, "5 GHz PP policy on MT7993: -1 firmware default, 0 off, 1 auto");

static bool zte_mru_supported(struct mt7996_dev *dev)
{
	return is_mt7990(&dev->mt76) && dev->has_eht &&
	       (of_machine_is_compatible("zte,g100s-17n3") ||
		of_machine_is_compatible("zte,g100p-17n3-256m") ||
		of_machine_is_compatible("zte,g100p-17n6"));
}

static bool zte_mru_ready(struct mt7996_dev *dev)
{
	struct mt7996_phy *phy = mt7996_band_phy(dev, NL80211_BAND_5GHZ);

	return phy && phy->mt76->band_idx == MT_BAND1 &&
	       phy->mt76->chandef.chan &&
	       phy->mt76->chandef.chan->band == NL80211_BAND_5GHZ &&
	       test_bit(MT76_STATE_RUNNING, &phy->mt76->state) &&
	       !test_bit(MT76_MCU_RESET, &dev->mphy.state) &&
	       !(READ_ONCE(dev->recovery.state) & MT_MCU_CMD_WDT_MASK);
}

static void zte_mru_load_state(const struct mt7996_dev *dev,
			       struct fwk_mru_state *st)
{
	int8_t boot = (mru_boot == 0 || mru_boot == 1) ? (int8_t)mru_boot : -1;

	ferro_wifi_mru_init(st, boot);
	st->bss_mask = dev->zte_mru_bss;
	st->request = dev->zte_mru_request;
	st->ack = dev->zte_mru_ack;
	st->pending = dev->zte_mru_pending;
}

static void zte_mru_store_state(struct mt7996_dev *dev,
				const struct fwk_mru_state *st)
{
	dev->zte_mru_bss = st->bss_mask;
	dev->zte_mru_request = st->request;
	dev->zte_mru_ack = st->ack;
	dev->zte_mru_pending = st->pending;
}

static int zte_mru_send_and_commit(struct mt7996_dev *dev,
				   struct fwk_mru_state *st,
				   bool enable, u8 cmd[FWK_PP_EN_CTRL_CMD_LEN])
{
	int mcu_ret, ret;

	mcu_ret = mt76_mcu_send_msg(&dev->mt76, MCU_WM_UNI_CMD(PP), cmd,
				    FWK_PP_EN_CTRL_CMD_LEN, true);
	ret = ferro_wifi_mru_finish_apply(st, enable, mcu_ret,
					  zte_mru_ready(dev));
	zte_mru_store_state(dev, st);
	return ret;
}

static int zte_mru_apply(struct mt7996_dev *dev, bool enable)
{
	struct fwk_mru_state st;
	u8 cmd[FWK_PP_EN_CTRL_CMD_LEN];
	int ret;

	lockdep_assert_held(&dev->mt76.mutex);
	zte_mru_load_state(dev, &st);
	ret = ferro_wifi_mru_begin_apply(&st, zte_mru_supported(dev),
					 zte_mru_ready(dev), enable, cmd);
	zte_mru_store_state(dev, &st);
	if (ret)
		return ret;
	return zte_mru_send_and_commit(dev, &st, enable, cmd);
}

void mt7996_zte_mru_replay(struct mt7996_dev *dev)
{
	struct fwk_mru_state st;
	u8 cmd[FWK_PP_EN_CTRL_CMD_LEN];
	bool enable = false;
	int act, ret;

	lockdep_assert_held(&dev->mt76.mutex);
	zte_mru_load_state(dev, &st);
	act = ferro_wifi_mru_prepare_replay(&st, zte_mru_supported(dev),
					    zte_mru_ready(dev), &enable, cmd);
	zte_mru_store_state(dev, &st);
	if (act <= 0) {
		if (act < 0 && act != -ENETDOWN)
			dev_warn_ratelimited(dev->mt76.dev,
					     "5 GHz MRU policy failed: %d\n", act);
		return;
	}
	ret = zte_mru_send_and_commit(dev, &st, enable, cmd);
	if (ret && ret != -ENETDOWN)
		dev_warn_ratelimited(dev->mt76.dev,
				     "5 GHz MRU policy failed: %d\n", ret);
}

void mt7996_zte_mru_bss(struct mt7996_phy *phy, u8 idx, bool active)
{
	struct mt7996_dev *dev = phy->dev;
	struct fwk_mru_state st;
	u8 cmd[FWK_PP_EN_CTRL_CMD_LEN];
	bool enable = false;
	int act, ret;

	lockdep_assert_held(&dev->mt76.mutex);
	zte_mru_load_state(dev, &st);
	act = ferro_wifi_mru_on_bss_change(&st, zte_mru_supported(dev),
					   zte_mru_ready(dev),
					   phy->mt76->band_idx, idx, active,
					   &enable, cmd);
	zte_mru_store_state(dev, &st);
	if (act <= 0) {
		if (act < 0 && act != -ENETDOWN)
			dev_warn_ratelimited(dev->mt76.dev,
					     "5 GHz MRU policy failed: %d\n", act);
		return;
	}
	ret = zte_mru_send_and_commit(dev, &st, enable, cmd);
	if (ret && ret != -ENETDOWN)
		dev_warn_ratelimited(dev->mt76.dev,
				     "5 GHz MRU policy failed: %d\n", ret);
}

static int zte_mru_get(void *data, u64 *val)
{
	struct mt7996_dev *dev = data;
	struct fwk_mru_state st;

	mutex_lock(&dev->mt76.mutex);
	zte_mru_load_state(dev, &st);
	*val = ferro_wifi_mru_debugfs_get(&st, zte_mru_ready(dev));
	mutex_unlock(&dev->mt76.mutex);
	return 0;
}

static int zte_mru_set(void *data, u64 val)
{
	struct mt7996_dev *dev = data;
	int ret;

	if (val > 1)
		return -EINVAL;
	mutex_lock(&dev->mt76.mutex);
	ret = zte_mru_apply(dev, val);
	mutex_unlock(&dev->mt76.mutex);
	return ret;
}

DEFINE_DEBUGFS_ATTRIBUTE(zte_mru_fops, zte_mru_get, zte_mru_set, "%llu\n");

void mt7996_zte_mru_debugfs(struct mt7996_dev *dev, struct dentry *dir)
{
	if (zte_mru_supported(dev))
		debugfs_create_file("zte_mru", 0600, dir, dev, &zte_mru_fops);
}
