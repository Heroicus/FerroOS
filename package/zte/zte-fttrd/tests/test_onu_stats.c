/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Host unit test for per-ONU MAC counters (#531) and static DBA BWmap stall
 * recovery (#535) in zx201_olt.c.
 */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define clock_gettime sim_clock_gettime
#define ioctl sim_ioctl
#define usleep sim_usleep

static int64_t sim_now_sec = 100;
static int sim_clock_gettime(clockid_t clk, struct timespec *ts)
{
	(void)clk;
	ts->tv_sec = (time_t)sim_now_sec;
	ts->tv_nsec = 0;
	return 0;
}

static int sim_usleep(unsigned int usec)
{
	(void)usec;
	return 0;
}

static int sim_ioctl(int fd, unsigned long cmd, ...);

#include "../src/zx201_olt.c"

#include <stdarg.h>

static uint32_t regs[0x100000];
static bool counters;
static unsigned int cnt_reads, cnt_stuck;
static uint32_t cnt_up[FTTR_MAX_ONUS * 24], cnt_down[FTTR_MAX_ONUS * 2];
static bool dba_stall;
static unsigned int dba_init_calls;
static uint32_t dba_last_cpu_ctrl;
static bool dba_fail_cbac_off;
static bool dba_ploam_restored;
static bool dba_tmctrl_restored;
static bool dba_burst_write_seen;

struct bwm_write_rec {
	uint32_t cmd;
	uint32_t hi;
	uint32_t lo;
};

struct ursm_write_rec {
	uint32_t cmd;
	uint32_t val;
};

static struct bwm_write_rec bwm_writes[128];
static unsigned int bwm_write_cnt;
static struct ursm_write_rec ursm_writes[16];
static unsigned int ursm_write_cnt;

/* Stubs for external symbols referenced by zx201_olt.c */
void fttr_sync_datapath_sysfs(struct fttr_ctx *ctx, bool force) { (void)ctx; (void)force; }
void fttr_flush_onu_datapath(uint8_t onu_id) { (void)onu_id; }
void fttr_schedule_relight(struct fttr_ctx *ctx, int delay_ms) { (void)ctx; (void)delay_ms; }
void fttr_arm_prov_timer(void) {}
int omci_olt_provision_onu(struct fttr_ctx *ctx, struct fttr_onu *onu) { (void)ctx; (void)onu; return 0; }
int omci_olt_poll_onu_telemetry(struct fttr_ctx *ctx, struct fttr_onu *onu) { (void)ctx; (void)onu; return 0; }
void omci_olt_free_onu(struct fttr_onu *onu) { (void)onu; }
bool ux3326_sample_burst_rssi_dbm(struct fttr_ctx *ctx, double *out_dbm) { (void)ctx; (void)out_dbm; return false; }

static uint32_t get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static void count_read(uint32_t *word, uint32_t data0)
{
	assert((word >= cnt_up && word < &cnt_up[FTTR_MAX_ONUS * 24]) ||
	       (word >= cnt_down && word < &cnt_down[FTTR_MAX_ONUS * 2]));
	if (++cnt_reads == cnt_stuck)
		return;
	regs[data0] = *word;
	*word = 0;
}

static int sim_ioctl(int fd, unsigned long cmd, ...)
{
	va_list ap;
	struct zx201_kreq *r;
	uint32_t reg, val;

	(void)fd;
	va_start(ap, cmd);
	r = va_arg(ap, struct zx201_kreq *);
	va_end(ap);

	reg = get_be32(r->address) >> 7;
	if (cmd == ZX201_IOC_WRITE) {
		val = get_be32(r->data);
		if (reg == ZX201_REG_DBA_CPU_CTRL)
			dba_last_cpu_ctrl = val;
		if (reg == ZX201_REG_DBA_CBAC && val == 0x00000000U) {
			dba_init_calls++;
			if (dba_fail_cbac_off) {
				errno = EIO;
				return -1;
			}
		}
		if (reg == ZX201_REG_DBA_PLOAM_CTRL && val == 0x00000011U)
			dba_ploam_restored = true;
		if (reg == ZX201_REG_DBA_TMCTRL && val == 0x00020000U)
			dba_tmctrl_restored = true;
		if (reg == ZX201_REG_DBA_BWMCMD)
			dba_burst_write_seen = true;
		regs[reg] = val;
		if (reg == ZX201_REG_DBA_BWMDAT0 &&
		    bwm_write_cnt < (sizeof(bwm_writes) / sizeof(bwm_writes[0]))) {
			bwm_writes[bwm_write_cnt].cmd = regs[ZX201_REG_DBA_BWMCMD];
			bwm_writes[bwm_write_cnt].hi = regs[ZX201_REG_DBA_BWMDAT1];
			bwm_writes[bwm_write_cnt].lo = val;
			bwm_write_cnt++;
		}
		if (reg == ZX201_REG_URSM_IND_DATA0 &&
		    ursm_write_cnt < (sizeof(ursm_writes) / sizeof(ursm_writes[0]))) {
			ursm_writes[ursm_write_cnt].cmd = regs[ZX201_REG_URSM_IND_CMD];
			ursm_writes[ursm_write_cnt].val = val;
			ursm_write_cnt++;
		}
		if (counters && reg == ZX201_REG_URX_IND_CMD && (val >> 20) == 0x100U)
			count_read(&cnt_up[val & 0xfffffU], ZX201_REG_URX_IND_DATA0);
		else if (counters && reg == ZX201_REG_DTX_IND_CMD && (val >> 20) == 0x103U)
			count_read(&cnt_down[val & 0xfffffU], ZX201_REG_DTX_IND_DATA0);
		return 0;
	}

	/* Read path */
	if (counters && cnt_reads == cnt_stuck &&
	    (reg == ZX201_REG_URX_IND_STA || reg == ZX201_REG_DTX_IND_STA)) {
		r->result_le = 0;
		return 0;
	}
	switch (reg) {
	case ZX201_REG_DTX_IND_STA:
	case ZX201_REG_URX_IND_STA:
	case ZX201_REG_URSM_IND_STA:
		r->result_le = htole32(1U);
		return 0;
	case ZX201_REG_DBA_BWMST:
		r->result_le = htole32(1U);
		return 0;
	case ZX201_REG_DBA_CHS:
		r->result_le = htole32(dba_stall ? 0U : 1U);
		return 0;
	case ZX201_REG_DBA_CBAC:
		r->result_le = htole32(1U << 16);
		return 0;
	case ZX201_REG_DBA_CBAS:
		r->result_le = htole32(0U);
		return 0;
	case ZX201_REG_CHIP_ID:
		r->result_le = htole32(0x201d0001U);
		return 0;
	default:
		r->result_le = htole32(regs[reg]);
		return 0;
	}
}

static void init_ctx(struct fttr_ctx *ctx)
{
	memset(ctx, 0, sizeof(*ctx));
	memset(regs, 0, sizeof(regs));
	memset(cnt_up, 0, sizeof(cnt_up));
	memset(cnt_down, 0, sizeof(cnt_down));
	ctx->periph_fd = 3;
	ctx->omci_sock = -1;
	ctx->bosa.i2c_fd = -1;
	ctx->cfg.enabled = true;
	ctx->hw_ready = true;
	ctx->laser_on = true;
	ctx->chip_id = 0x201d0001U;
	ctx->urx_ind_ok = true;
}

static void test_onu_stats(void)
{
	struct fttr_ctx ctx;
	struct zx201_onu_stats s;

	init_ctx(&ctx);
	counters = true;
	cnt_stuck = 0;

	/* Error paths */
	ctx.urx_ind_ok = false;
	assert(zx201_olt_onu_stats(&ctx, 0, &s) == -EOPNOTSUPP);
	ctx.urx_ind_ok = true;
	assert(zx201_olt_onu_stats(&ctx, FTTR_MAX_ONUS, &s) == -EINVAL);
	assert(zx201_olt_onu_stats(&ctx, 5, &s) == -ENOENT);
	ctx.laser_on = false;
	assert(zx201_olt_onu_stats(&ctx, 0, &s) == -ENETDOWN);
	ctx.laser_on = true;

	/* Per-ONU readback + clear-on-read for all 32 slots (including 16..31) */
	for (unsigned int id = 0; id < FTTR_MAX_ONUS; id++) {
		ctx.onus[id].present = ctx.onus[id].online = true;
		ctx.onus[id].onu_id = (uint8_t)id;
		for (uint32_t i = 0; i < 24U; i++)
			cnt_up[id * 24U + i] = ((id + 1U) << 16) | i;
		cnt_down[id * 2U] = 1000U + id;
		cnt_down[id * 2U + 1U] = 2000U + id;
		assert(zx201_olt_onu_stats(&ctx, id, &s) == 0);
		assert(s.up_ploam_valid == ((id + 1U) << 16));
		assert(s.up_ploam_errors % 65536U == 1U);
		assert(s.up_ploam_fifo_full % 65536U == 2U);
		assert(s.up_fec_error_blocks % 65536U == 5U);
		assert(s.up_fec_error_bits % 65536U == 6U);
		assert(s.up_fec_corrected_blocks % 65536U == 7U);
		assert(s.up_fec_code_blocks % 65536U == 8U);
		assert(s.up_gem_bytes % 65536U == 16U);
		assert(s.up_burst_detected == id + 1U);
		assert(s.up_burst_lost == 12U);
		assert(s.up_bip_errors == (((id + 1U) << 16) | 13U));
		assert(s.up_gem_ogsl == id + 1U && s.up_gem_ocg == 15U);
		assert(s.down_gem_frames == 1000U + id);
		assert(s.down_payload_bytes == 2000U + id);
		assert(zx201_olt_onu_stats(&ctx, id, &s) == 0);
		assert(!s.up_gem_bytes && !s.up_burst_lost && !s.up_bip_errors);
	}

	/* Shared burst accumulator with poll tick */
	zx201_burst_tick(&ctx);
	cnt_up[12] = (70U << 16) | 3U;
	zx201_burst_tick(&ctx);
	assert(ctx.onus[0].burst_det_delta == 70U);
	cnt_up[12] = (5U << 16) | 1U;
	assert(zx201_olt_onu_stats(&ctx, 0, &s) == 0);
	assert(s.up_burst_detected == 75U && s.up_burst_lost == 4U);
	zx201_burst_tick(&ctx);
	assert(ctx.onus[0].burst_det_delta == 5U);

	/* 64-bit accumulation prevents 32-bit wrap */
	ctx.onus[0].stats_burst_det = (uint64_t)UINT32_MAX + 10ULL;
	ctx.onus[0].stats_burst_lost = (uint64_t)UINT32_MAX + 20ULL;
	ctx.onus[0].stats_bip = (uint64_t)UINT32_MAX + 30ULL;
	cnt_up[12] = (2U << 16) | 1U;
	cnt_up[13] = 3U;
	assert(zx201_olt_onu_stats(&ctx, 0, &s) == 0);
	assert(s.up_burst_detected == (uint64_t)UINT32_MAX + 12ULL);
	assert(s.up_burst_lost == (uint64_t)UINT32_MAX + 21ULL);
	assert(s.up_bip_errors == (uint64_t)UINT32_MAX + 33ULL);

	/* Ranging-phase noise discarded by burst reset */
	cnt_up[12] = (9U << 16) | 2U;
	cnt_up[13] = 3U;
	zx201_onu_burst_reset(&ctx, &ctx.onus[0]);
	assert(zx201_olt_onu_stats(&ctx, 0, &s) == 0);
	assert(!s.up_burst_detected && !s.up_burst_lost && !s.up_bip_errors);

	/* Any stuck indirect read fails without clobbering *stats */
	for (unsigned int n = 1; n <= 13U; n++) {
		cnt_reads = 0;
		cnt_stuck = n;
		memset(&s, 0x55, sizeof(s));
		assert(zx201_olt_onu_stats(&ctx, 0, &s) == -EIO);
		assert(cnt_reads == n);
		assert(s.up_ploam_valid == 0x55555555U);
	}
	counters = false;
	cnt_stuck = 0;
	printf("test_onu_stats: OK (%u ONUs, 13 stuck-read checks, 64-bit accum)\n",
	       FTTR_MAX_ONUS);
}

static void test_dba_recovery(void)
{
	struct fttr_ctx ctx;
	struct zx201_bwm_entry map = zx201_make_bwm(0x0fffU, 0, 0,
						    ZX201_BWM_EMPTY_ACCESS |
						    ZX201_BWM_END_OF_FRM |
						    ZX201_BWM_END_OF_MAP);

	init_ctx(&ctx);
	counters = false;
	dba_stall = false;
	dba_init_calls = 0;
	dba_fail_cbac_off = false;
	dba_ploam_restored = false;
	dba_tmctrl_restored = false;
	sim_now_sec = 100;

	/* Healthy commit sets dba_active and keeps streak=0 */
	assert(zx201_dba_commit_bwmap(&ctx, &map, 1, 0) == 0);
	assert(ctx.dba_active && ctx.dba_fail_streak == 0);

	/* 1st & 2nd stalls clear dba_active, do NOT recover yet */
	dba_stall = true;
	assert(zx201_dba_commit_bwmap(&ctx, &map, 1, 0) == -EBUSY);
	assert(!ctx.dba_active && ctx.dba_fail_streak == 1 && dba_init_calls == 0);
	assert(zx201_dba_commit_bwmap(&ctx, &map, 1, 0) == -EBUSY);
	assert(!ctx.dba_active && ctx.dba_fail_streak == 2 && dba_init_calls == 0);

	/* 3rd stall triggers recovery and restores static DBA registers */
	assert(zx201_dba_commit_bwmap(&ctx, &map, 1, 0) == -EBUSY);
	assert(!ctx.dba_active && ctx.dba_fail_streak == 3);
	assert(dba_init_calls == 1 && dba_ploam_restored && dba_tmctrl_restored);
	assert(dba_last_cpu_ctrl == 0U);

	/* 4th stall within 30s cooldown does NOT reinit again */
	sim_now_sec = 120;
	assert(zx201_dba_commit_bwmap(&ctx, &map, 1, 0) == -EBUSY);
	assert(ctx.dba_fail_streak == 4 && dba_init_calls == 1);

	/* Discovery retry throttled when dba_fail_streak >= 3 (poll_tick 2 != 1 mod 3) */
	ctx.poll_tick = 1; /* incremented to 2 inside poll */
	dba_burst_write_seen = false;
	(void)zx201_olt_poll_ploam_and_ranging(&ctx);
	assert(!dba_burst_write_seen);

	/* After 30s cooldown, recovery triggers again; error in init releases CPU_CTRL */
	sim_now_sec = 131;
	dba_fail_cbac_off = true;
	assert(zx201_dba_commit_bwmap(&ctx, &map, 1, 0) == -EBUSY);
	assert(dba_init_calls == 2);
	assert(dba_last_cpu_ctrl == 0U);

	/* Commit recovers when stall clears */
	dba_stall = false;
	dba_fail_cbac_off = false;
	assert(zx201_dba_commit_bwmap(&ctx, &map, 1, 0) == 0);
	assert(ctx.dba_active && ctx.dba_fail_streak == 0);
	printf("test_dba_recovery: OK (streak=3 trigger, 30s cooldown, throttle, CPU_CTRL release)\n");
}

static void test_32_onu_scaling(void)
{
	static struct fttr_ctx ctx;
	uint8_t raw_sn[8] = { 'Z', 'T', 'E', 'G', 0x00, 0x00, 0x00, 0x00 };
	char sn[17];

	assert(FTTR_MAX_ONUS == 32);
	init_ctx(&ctx);
	counters = false;
	dba_stall = false;
	ctx.cfg.auto_auth = true;
	ctx.cfg.rogue_detect = true;

	/* 1. Allocate all 32 ONU slots (0..31), verify GEM/AllocID mapping, 33rd returns NULL */
	for (unsigned int i = 0; i < FTTR_MAX_ONUS; i++) {
		struct fttr_onu *o;

		raw_sn[7] = (uint8_t)(i + 1U);
		format_gpon_sn(raw_sn, sn);
		o = alloc_or_find_onu(&ctx, sn, raw_sn);
		assert(o != NULL);
		assert(o == &ctx.onus[i]);
		assert(o->onu_id == i);
		assert(o->omci_gem == i);
		assert(o->data_gem == 0x0100U + i);
		assert(o->alloc_id == 0x0100U + i);
		o->online = true;
		o->state = ONU_STATE_OMCI_SYNCED;
	}
	raw_sn[7] = 33U;
	format_gpon_sn(raw_sn, sn);
	assert(alloc_or_find_onu(&ctx, sn, raw_sn) == NULL);

	/* 2. 32-ONU steady DBA BWmap: 64 grants, strictly non-overlapping, gap >= 152B (>= 147B max preamble) */
	bwm_write_cnt = 0;
	zx201_dba_rebuild_steady_map(&ctx);
	assert(bwm_write_cnt == FTTR_MAX_ONUS * 2U);
	uint16_t grant_32 = ctx.us_data_grant_bytes;
	assert(grant_32 == 257U);
	uint16_t prev_end = 0;
	uint16_t first_start = 0;
	for (unsigned int k = 0; k < FTTR_MAX_ONUS; k++) {
		const struct bwm_write_rec *r_omci = &bwm_writes[k * 2U];
		const struct bwm_write_rec *r_data = &bwm_writes[k * 2U + 1U];
		uint16_t s1 = (uint16_t)(r_omci->lo >> 16);
		uint16_t e1 = (uint16_t)(r_omci->lo & 0xffffU);
		uint16_t s2 = (uint16_t)(r_data->lo >> 16);
		uint16_t e2 = (uint16_t)(r_data->lo & 0xffffU);
		uint16_t alloc1 = (uint16_t)((r_omci->hi >> 12) & 0x0fffU);
		uint16_t alloc2 = (uint16_t)((r_data->hi >> 12) & 0x0fffU);
		uint32_t expected_end_flags = (k == FTTR_MAX_ONUS - 1U) ?
			(ZX201_BWM_END_OF_FRM | ZX201_BWM_END_OF_MAP) : 0U;

		assert((r_omci->cmd & 0xfffffU) == k * 2U);
		assert((r_data->cmd & 0xfffffU) == k * 2U + 1U);
		assert(alloc1 == k);
		assert(alloc2 == 0x0100U + k);
		assert(s1 >= 64U && e1 >= s1);
		assert(s2 == (uint16_t)(e1 + 1U)); /* contiguous single burst */
		assert(e2 >= s2 && e2 < 19300U);
		assert((r_omci->hi & (ZX201_BWM_FIRST_OF_BURST | ZX201_BWM_PLOAM_EN)) ==
		       (ZX201_BWM_FIRST_OF_BURST | ZX201_BWM_PLOAM_EN));
		assert((r_data->hi & ZX201_BWM_LAST_OF_BURST) == ZX201_BWM_LAST_OF_BURST);
		assert((r_data->hi & (ZX201_BWM_END_OF_FRM | ZX201_BWM_END_OF_MAP)) ==
		       expected_end_flags);
		if (k == 0) {
			first_start = s1;
		} else {
			assert(s1 > prev_end);
			assert((uint32_t)s1 - ((uint32_t)prev_end + 1U) >= FTTR_BURST_GAP);
			assert((uint32_t)s1 - ((uint32_t)prev_end + 1U) >= (0x70U + 0x20U + 3U));
		}
		prev_end = e2;
	}
	/* Frame wrap-around gap between ONU 31 and next frame's ONU 0 */
	assert((19440U - ((uint32_t)prev_end + 1U)) + first_start >= FTTR_BURST_GAP);

	/* 3. Rogue ONU-ID >= 16 isolates exact ONU 23 (NOT aliased ONU 7); out-of-range >= 32 is safe */
	regs[ZX201_REG_ROGUE_RESULT] = 0x80000017U; /* BIT31 + onu_id=23 */
	(void)zx201_olt_poll_ploam_and_ranging(&ctx);
	assert(ctx.rogue_alarm && ctx.rogue_slot == 23);
	assert(ctx.onus[23].blocked && !ctx.onus[23].online &&
	       ctx.onus[23].state == ONU_STATE_ROGUE_ISOLATED);
	assert(!ctx.onus[7].blocked && ctx.onus[7].online);
	assert(ctx.us_data_grant_bytes == 276U); /* 31 remaining ONUs */

	regs[ZX201_REG_ROGUE_RESULT] = 0x80000055U; /* BIT31 + onu_id=85 (>= FTTR_MAX_ONUS) */
	(void)zx201_olt_poll_ploam_and_ranging(&ctx);
	assert(ctx.rogue_alarm && ctx.rogue_slot == 85);
	assert(!ctx.onus[21].blocked && ctx.onus[21].online); /* 85 & 0x1f = 21 untouched */
	assert(!ctx.onus[5].blocked && ctx.onus[5].online);   /* 85 & 0x0f = 5 untouched */
	regs[ZX201_REG_ROGUE_RESULT] = 0U;

	/* 4. URSM GEM destination routing: rsm_des_0 (0x01) for 0..2047, rsm_des_1 (0x11) for 2048..4095 */
	ursm_write_cnt = 0;
	assert(zx201_set_gem_dest(&ctx, 0x001fU, 2U) == 0); /* ONU 31 OMCI */
	assert(zx201_set_gem_dest(&ctx, 0x011fU, 1U) == 0); /* ONU 31 data */
	assert(zx201_set_gem_dest(&ctx, 0x0ffdU, 1U) == 0); /* Multicast GEM (4093) */
	assert(zx201_set_gem_dest(&ctx, 0x0ffeU, 1U) == 0); /* Broadcast GEM (4094) */
	assert(zx201_set_gem_dest(&ctx, 0x1000U, 1U) == -EINVAL);
	assert(ursm_write_cnt == 4U);
	assert(ursm_writes[0].cmd == 0x0010001fU && ursm_writes[0].val == 2U);
	assert(ursm_writes[1].cmd == 0x0010011fU && ursm_writes[1].val == 1U);
	assert(ursm_writes[2].cmd == 0x011007fdU && ursm_writes[2].val == 1U);
	assert(ursm_writes[3].cmd == 0x011007feU && ursm_writes[3].val == 1U);

	printf("test_32_onu_scaling: OK (32 ONUs, 64 BWmap grants data32=%uB data31=%uB gap>=%uB, rogue23/oob85, URSM rsm_des_0/1)\n",
	       grant_32, ctx.us_data_grant_bytes, FTTR_BURST_GAP);
}

int main(void)
{
	test_onu_stats();
	test_dba_recovery();
	test_32_onu_scaling();
	return 0;
}
