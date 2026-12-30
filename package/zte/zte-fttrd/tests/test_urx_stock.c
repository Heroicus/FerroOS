/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Dedicated unit test for:
 * - #500 + #521: Stock 2x GURX receiver profile (auto -> stock default, legacy
 *   fallback, native 1.244G profile, exact register write sequence & PLOAMd)
 * - #499: Garbled-SN relight cap at FTTR_GARBLED_MAX=12, reset on link-up
 * - #501: DOWi-gated EqD drift control
 * - 8d5beede + 7c13c67b + 4304a4b6: OMCI RX/TX counters, unsolicited alarm
 *   preservation, prov_sent isolation of local send failures
 *
 * Build & run on host:
 *   cc -std=gnu11 -Wall -Wextra -Werror -I../src test_urx_stock.c -o test_urx_stock && ./test_urx_stock
 */
#include <arpa/inet.h>
#include <assert.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int sim_ioctl(int fd, unsigned long cmd, ...);
static int sim_usleep(unsigned int us);
static int sim_clock(clockid_t id, struct timespec *ts);
static ssize_t sim_send(int fd, const void *buf, size_t n, int flags);
static ssize_t sim_recv(int fd, void *buf, size_t n, int flags);
static int sim_glob(const char *pattern, int flags,
		    int (*errfunc)(const char *, int), glob_t *pglob);
static void sim_globfree(glob_t *pglob);
static int sim_open(const char *path, int oflag, ...);
static ssize_t sim_write(int fd, const void *buf, size_t count);
static int sim_close(int fd);

#define ioctl sim_ioctl
#define usleep sim_usleep
#define clock_gettime sim_clock
#define send sim_send
#define recv sim_recv
#define glob sim_glob
#define globfree sim_globfree
#define open sim_open
#define write sim_write
#define close sim_close
#include "../src/zx201_olt.c"
#include "../src/omci_olt.c"
#undef glob
#undef globfree
#undef open
#undef write
#undef close

struct reg_write_rec {
	uint32_t reg;
	uint32_t val;
};

struct ploamd_rec {
	uint8_t onu_id;
	uint8_t msg_id;
	uint8_t pl[10];
};

static struct fttr_ctx ctx;
static int64_t now_us;
static uint32_t regs[0xc0000];
static uint32_t urx_tcont[0x1000];
static uint32_t sim_drift_pos, sim_drift_neg, sim_onu_alarm;
static uint32_t sim_ploamu_err_bump;
static bool sim_break_urx_ind;

static struct reg_write_rec wlog[512];
static unsigned int wlog_n;
static struct ploamd_rec plog[128];
static unsigned int plog_n;
static unsigned int relight_calls;

static struct zx201_omci_frame rxq[32];
static unsigned int rxn;
static int sim_rx_err;
static bool sim_rx_short;
static int sim_tx_err;
static bool sim_tx_short;

static int sim_clock(clockid_t id, struct timespec *ts)
{
	(void)id;
	ts->tv_sec = (time_t)(now_us / 1000000);
	ts->tv_nsec = (long)((now_us % 1000000) * 1000);
	return 0;
}

static int sim_usleep(unsigned int us)
{
	now_us += us;
	return 0;
}

static void record_ploamd(void)
{
	uint32_t d0 = regs[ZX201_REG_PLOAMD_DATA0];
	uint32_t d1 = regs[ZX201_REG_PLOAMD_DATA1];
	uint32_t d2 = regs[ZX201_REG_PLOAMD_DATA2];

	if (plog_n >= sizeof(plog) / sizeof(plog[0]))
		return;
	struct ploamd_rec *p = &plog[plog_n++];
	p->onu_id = (uint8_t)(d0 >> 24);
	p->msg_id = (uint8_t)(d0 >> 16);
	p->pl[0] = (uint8_t)(d0 >> 8);
	p->pl[1] = (uint8_t)d0;
	p->pl[2] = (uint8_t)(d1 >> 24);
	p->pl[3] = (uint8_t)(d1 >> 16);
	p->pl[4] = (uint8_t)(d1 >> 8);
	p->pl[5] = (uint8_t)d1;
	p->pl[6] = (uint8_t)(d2 >> 24);
	p->pl[7] = (uint8_t)(d2 >> 16);
	p->pl[8] = (uint8_t)(d2 >> 8);
	p->pl[9] = (uint8_t)d2;
}

static uint32_t sim_urx_read(void)
{
	uint32_t mem = (regs[ZX201_REG_URX_IND_CMD] >> 20) & 0xffU;
	uint32_t addr = regs[ZX201_REG_URX_IND_CMD] & 0xfffffU;

	if (sim_break_urx_ind)
		return 0xdeadbeefU;
	if (mem == ZX201_URX_MEM_TCONT)
		return urx_tcont[addr & 0xfffU];
	if (mem == ZX201_URX_MEM_ONU_ALARM)
		return sim_onu_alarm;
	if (mem == ZX201_URX_MEM_ONU_INFO) {
		uint32_t word = addr % ZX201_URX_ONU_INFO_WORDS;
		if (word == ZX201_URX_INFO_DRIFT_POS)
			return sim_drift_pos;
		if (word == ZX201_URX_INFO_DRIFT_NEG)
			return sim_drift_neg;
	}
	return 0U;
}

static int sim_ioctl(int fd, unsigned long cmd, ...)
{
	struct zx201_kreq *r;
	uint32_t reg, val;
	va_list ap;

	(void)fd;
	va_start(ap, cmd);
	r = va_arg(ap, struct zx201_kreq *);
	va_end(ap);
	if (cmd != ZX201_IOC_READ && cmd != ZX201_IOC_WRITE)
		return 0;
	reg = (((uint32_t)r->address[0] << 24) | ((uint32_t)r->address[1] << 16) |
	       ((uint32_t)r->address[2] << 8) | r->address[3]) >> 7;
	assert(reg < sizeof(regs) / sizeof(regs[0]));
	if (cmd == ZX201_IOC_WRITE) {
		val = ((uint32_t)r->data[0] << 24) | ((uint32_t)r->data[1] << 16) |
		      ((uint32_t)r->data[2] << 8) | r->data[3];
		if (wlog_n < sizeof(wlog) / sizeof(wlog[0])) {
			wlog[wlog_n].reg = reg;
			wlog[wlog_n].val = val;
			wlog_n++;
		}
		if (reg == ZX201_REG_PLOAMD_CTRL)
			record_ploamd();
		else
			regs[reg] = val;
		if (reg == ZX201_REG_DBA_CBAC && (val & (1U << 8)) && sim_ploamu_err_bump)
			regs[ZX201_REG_PLOAMU_ERR] += sim_ploamu_err_bump;
		if (reg == ZX201_REG_URX_IND_DATA0 &&
		    (regs[ZX201_REG_URX_IND_CMD] >> 20) == ZX201_URX_MEM_TCONT)
			urx_tcont[regs[ZX201_REG_URX_IND_CMD] & 0xfffU] = val;
		return 0;
	}
	switch (reg) {
	case ZX201_REG_CHIP_ID:
		val = 0x201d0001U;
		break;
	case ZX201_REG_INNER_LINK:
	case ZX201_REG_URX_IND_STA:
	case ZX201_REG_DTX_IND_STA:
	case ZX201_REG_URSM_IND_STA:
	case ZX201_REG_DBA_BWMST:
	case ZX201_REG_DBA_CHS:
		val = 1U;
		break;
	case ZX201_REG_DBA_CBAC:
		val = (regs[reg] & ~(1U << 8)) | (1U << 16);
		break;
	case ZX201_REG_URX_IND_DATA0:
		val = (regs[ZX201_REG_URX_IND_CMD] & ZX201_URX_IND_RD) ?
		      sim_urx_read() : regs[reg];
		break;
	default:
		val = regs[reg];
		break;
	}
	r->result_le = htole32(val);
	return 0;
}

static ssize_t sim_send(int fd, const void *buf, size_t n, int flags)
{
	(void)fd;
	(void)buf;
	(void)flags;
	if (sim_tx_err) {
		errno = sim_tx_err;
		return -1;
	}
	if (sim_tx_short)
		return (ssize_t)n - 1;
	return (ssize_t)n;
}

static ssize_t sim_recv(int fd, void *buf, size_t n, int flags)
{
	(void)fd;
	(void)flags;
	if (sim_rx_err) {
		errno = sim_rx_err;
		sim_rx_err = 0;
		return -1;
	}
	if (sim_rx_short) {
		sim_rx_short = false;
		memset(buf, 0, n - 1U);
		return (ssize_t)n - 1;
	}
	if (!rxn) {
		errno = EAGAIN;
		return -1;
	}
	memcpy(buf, &rxq[0], n);
	memmove(&rxq[0], &rxq[1], --rxn * sizeof(rxq[0]));
	return (ssize_t)n;
}

static char *sim_ctrl_paths[] = { (char *)"/sim/fttr_ctrl", NULL };

static int sim_glob(const char *pattern, int flags,
		    int (*errfunc)(const char *, int), glob_t *pglob)
{
	(void)pattern;
	(void)flags;
	(void)errfunc;
	memset(pglob, 0, sizeof(*pglob));
	pglob->gl_pathc = 1;
	pglob->gl_pathv = sim_ctrl_paths;
	return 0;
}

static void sim_globfree(glob_t *pglob) { (void)pglob; }

static int sim_open(const char *path, int oflag, ...)
{
	(void)oflag;
	if (strcmp(path, "/sim/fttr_ctrl") == 0)
		return 99;
	if (strcmp(path, "/dev/peripheral") == 0)
		return 77;
	errno = ENOENT;
	return -1;
}

static ssize_t sim_write(int fd, const void *buf, size_t count)
{
	(void)buf;
	return fd == 99 ? (ssize_t)count : -1;
}

static int sim_close(int fd) { (void)fd; return 0; }

/* External stubs */
void fttr_sync_datapath_sysfs(struct fttr_ctx *c, bool force) { (void)c; (void)force; }
void fttr_flush_onu_datapath(uint8_t onu_id) { (void)onu_id; }
void fttr_arm_prov_timer(void) {}
bool ux3326_sample_burst_rssi_dbm(struct fttr_ctx *c, double *out_dbm)
{
	(void)c;
	if (out_dbm)
		*out_dbm = 0.0;
	return false;
}

void fttr_schedule_relight(struct fttr_ctx *c, int delay_ms)
{
	(void)c;
	(void)delay_ms;
	relight_calls++;
}

static void reset_sim(uint32_t serdes_rate, uint8_t urx_profile)
{
	omci_olt_cleanup(&ctx);
	memset(&ctx, 0, sizeof(ctx));
	memset(regs, 0, sizeof(regs));
	memset(urx_tcont, 0, sizeof(urx_tcont));
	wlog_n = 0;
	plog_n = 0;
	rxn = 0;
	relight_calls = 0;
	sim_drift_pos = 0;
	sim_drift_neg = 0;
	sim_onu_alarm = 0;
	sim_ploamu_err_bump = 0;
	sim_break_urx_ind = false;
	sim_rx_err = 0;
	sim_rx_short = false;
	sim_tx_err = 0;
	sim_tx_short = false;
	now_us = 1000000000LL;

	regs[ZX201_REG_PON_SERDES_RATE] = serdes_rate;
	regs[ZX201_REG_RSSI_TRIG] = 0x00123456U; /* lower bits must be preserved by BIT30 RMW */
	regs[ZX201_REG_GREG_XGPON_SEL] = 0x02000254U;
	regs[ZX201_REG_URX_PON_201] = 0x07f907ffU;

	ctx.periph_fd = -1;
	ctx.omci_sock = 5;
	ctx.bosa.i2c_fd = -1;
	ctx.bosa.calibrated = true;
	ctx.cfg.enabled = true;
	ctx.cfg.auto_auth = true;
	ctx.cfg.urx_profile = urx_profile;
	ctx.cfg.drift_mode = FTTR_DRIFT_AUTO;
	ctx.cfg.drift_limit = FTTR_DRIFT_LIMIT;
	ctx.cfg.drift_interval_ms = FTTR_DRIFT_INTERVAL_MS;
}

static int find_write(uint32_t reg, uint32_t val, int start_idx)
{
	for (unsigned int i = (unsigned int)start_idx; i < wlog_n; i++) {
		if (wlog[i].reg == reg && wlog[i].val == val)
			return (int)i;
	}
	return -1;
}

static void test_urx_stock_default(void)
{
	/* 2x oversampling: BIT25 == 0 -> auto MUST select FTTR_URX_STOCK (#521) */
	reset_sim(0x60002200U, FTTR_URX_AUTO);
	assert(zx201_olt_hw_init(&ctx) == 0);
	assert(ctx.urx_2x == true);
	assert(ctx.urx_prof == FTTR_URX_STOCK);
	assert(ctx.urx_ind_ok == true);
	assert(fttr_drift_mode(&ctx) == FTTR_DRIFT_ON);

	/* Exact register values verified against stock Drv_G_LinkCfgSet (#500) */
	assert(regs[ZX201_REG_OPT_CTRL_CFG] == 0x00000008U);
	assert(regs[ZX201_REG_GREG_XGPON_SEL] == 0x00000f54U);
	assert(regs[ZX201_REG_URX_DEL_CFG1] == 0x2fab5983U);
	assert(regs[ZX201_REG_URX_ALARMCFG] == 0x00000344U);
	assert(regs[ZX201_REG_URX_PLM_CRC_FIL_EN] == 1U);
	assert(regs[ZX201_REG_URX_RXCFG] == 0x0000010cU);
	assert(find_write(ZX201_REG_URX_RXCFG, 0x000010eeU, 0) < 0); /* never written in stock */
	assert(regs[ZX201_REG_URX_NBCDR] == 0x00010400U);
	assert(regs[ZX201_REG_URX_WIN_CFG] == 0x301d211dU);
	assert(regs[ZX201_REG_URX_PONRST] == 0xa62e9939U);
	assert(regs[ZX201_REG_RSSI_TRIG] == (0x00123456U | (1U << 30)));
	assert(regs[ZX201_REG_URX_OPT_RSTCFG] == 0x000d0039U);
	assert(regs[ZX201_REG_URX_BCDR_RSTCFG] == 0x0000142eU);
	assert(regs[ZX201_REG_URX_BCDR_SETCFG] == 0x00001430U);
	assert(regs[ZX201_REG_URX_PON_201] == 0x07fd07ffU);
	assert(regs[ZX201_REG_URX_AES_SM4] == 0U);
	assert(regs[ZX201_REG_DBA_PLO_BYTE_G] == 0x31013100U);
	assert(regs[ZX201_REG_DBA_PLO_BYTE_G2] == 0x51014200U);

	/* Verify PONRST (0x030225=0xa62e9939) was latched TWICE: once before
	 * BCDR_OPT/RST/SET (0x030290..92) and a second time AFTER them!
	 */
	int p1 = find_write(ZX201_REG_URX_PONRST, 0xa62e9939U, 0);
	int r90 = find_write(ZX201_REG_URX_OPT_RSTCFG, 0x000d0039U, 0);
	int r91 = find_write(ZX201_REG_URX_BCDR_RSTCFG, 0x0000142eU, 0);
	int r92 = find_write(ZX201_REG_URX_BCDR_SETCFG, 0x00001430U, 0);
	int p2 = find_write(ZX201_REG_URX_PONRST, 0xa62e9939U, r92 + 1);
	assert(p1 >= 0 && r90 > p1 && r91 > r90 && r92 > r91 && p2 > r92);

	/* Verify broadcast Upstream_Overhead[7]=0x20 and Extended_Burst_Length=0x77/0x11 */
	assert(plog_n >= 2U);
	assert(plog[0].onu_id == 0xffU && plog[0].msg_id == 0x01U);
	assert(plog[0].pl[7] == 0x20U);
	assert(plog[1].onu_id == 0xffU && plog[1].msg_id == 0x14U);
	assert(plog[1].pl[0] == FTTR_T3_PRERANGED && plog[1].pl[0] == 0x77U);
	assert(plog[1].pl[1] == FTTR_T3_RANGED && plog[1].pl[1] == 0x11U);

	/* Broken URX indirect readback cleanly marks urx_ind_ok=false */
	reset_sim(0x60002200U, FTTR_URX_AUTO);
	sim_break_urx_ind = true;
	assert(zx201_olt_hw_init(&ctx) == 0);
	assert(ctx.urx_ind_ok == false);

	printf("test_urx_stock_default (#500/#521): passed\n");
}

static void test_urx_legacy_and_native(void)
{
	/* Explicit legacy fallback on 2x board */
	reset_sim(0x60002200U, FTTR_URX_LEGACY);
	assert(zx201_olt_hw_init(&ctx) == 0);
	assert(ctx.urx_2x == true && ctx.urx_prof == FTTR_URX_LEGACY);
	assert(regs[ZX201_REG_OPT_CTRL_CFG] == 0x0000000bU);
	assert(regs[ZX201_REG_URX_RXCFG] == 0x000010eeU);
	assert(regs[ZX201_REG_GREG_XGPON_SEL] == 0x02000e54U);
	assert(regs[ZX201_REG_URX_PLM_CRC_FIL_EN] == 0U);
	assert(regs[ZX201_REG_URX_DEL_CFG1] == 0x0fab5983U);
	assert(regs[ZX201_REG_URX_NBCDR] == 0x00010404U);
	assert(regs[ZX201_REG_URX_PONRST] == 0xa6409939U);
	assert(regs[ZX201_REG_DBA_PLO_BYTE_G2] == 0x56014700U);
	assert(plog_n >= 2U);
	assert(plog[0].msg_id == 0x01U && plog[0].pl[7] == 0x00U);
	assert(plog[1].msg_id == 0x14U && plog[1].pl[0] == 0x28U && plog[1].pl[1] == 0x20U);

	/* Native 1.244G board (BIT25 == 1) */
	reset_sim(0x62002200U, FTTR_URX_AUTO);
	assert(zx201_olt_hw_init(&ctx) == 0);
	assert(ctx.urx_2x == false && ctx.urx_prof == FTTR_URX_AUTO);
	assert(fttr_drift_mode(&ctx) == FTTR_DRIFT_OFF);
	assert(regs[ZX201_REG_OPT_CTRL_CFG] == 0x0000000bU);
	assert(regs[ZX201_REG_URX_RXCFG] == 0x000010eeU);
	assert(regs[ZX201_REG_URX_WIN_CFG] == 0x3f173019U);
	assert(regs[ZX201_REG_URX_OPT_RSTCFG] == 0x000d0034U);
	assert(regs[ZX201_REG_URX_BCDR_RSTCFG] == 0x0000142fU);
	assert(regs[ZX201_REG_URX_PONRST] == 0x142ca637U);
	assert((regs[ZX201_REG_URX_PON_201] & (1U << 18)) != 0U);
	assert(plog[0].msg_id == 0x01U && plog[0].pl[7] == 0x00U);
	assert(plog[1].msg_id == 0x14U && plog[1].pl[0] == 0x40U && plog[1].pl[1] == 0x40U);

	printf("test_urx_legacy_and_native (#500/#521): passed\n");
}

static void test_garbled_relight_cap_and_reset(void)
{
	reset_sim(0x60002200U, FTTR_URX_AUTO);
	assert(zx201_olt_hw_init(&ctx) == 0);
	assert(zx201_olt_set_laser(&ctx, true) == 0);

	/* End-to-end stock discovery path: plm_crc_fil_en=1 keeps FIFO empty,
	 * so zx201_discover_gpon() must detect garbled SNs via ZX201_REG_PLOAMU_ERR delta.
	 */
	sim_ploamu_err_bump = 2U;
	ctx.force_rescan = true;
	(void)zx201_olt_poll_ploam_and_ranging(&ctx);
	assert(ctx.garbled_streak == 1U && relight_calls == 0U);
	ctx.force_rescan = true;
	(void)zx201_olt_poll_ploam_and_ranging(&ctx);
	assert(relight_calls == 1U && ctx.garbled_relights == 1U && ctx.relight_pending);
	sim_ploamu_err_bump = 0U;
	zx201_olt_relight_complete(&ctx);

	/* Repeated garbled SN rounds must trigger relights up to FTTR_GARBLED_MAX=12 and stop */
	for (unsigned int attempt = 1; attempt < FTTR_GARBLED_MAX + 5U; attempt++) {
		now_us += 70LL * 1000000LL;
		zx201_garbled_relight(&ctx, 3U, false, false);
		zx201_garbled_relight(&ctx, 3U, false, false);
		if (ctx.relight_pending)
			zx201_olt_relight_complete(&ctx);
	}
	assert(relight_calls == FTTR_GARBLED_MAX);
	assert(ctx.garbled_relight_total == FTTR_GARBLED_MAX);
	assert(ctx.garbled_relights > FTTR_GARBLED_MAX);
	assert(ctx.laser_on == true);

	/* Link-up resets garbled_relights and garbled_streak */
	ctx.onus[0].present = true;
	ctx.onus[0].online = true;
	zx201_garbled_relight(&ctx, 0U, false, false);
	assert(ctx.garbled_relights == 0U && ctx.garbled_streak == 0U);

	/* Going offline again allows fresh garbled relight */
	ctx.onus[0].online = false;
	now_us += 70LL * 1000000LL;
	zx201_garbled_relight(&ctx, 2U, false, false);
	zx201_garbled_relight(&ctx, 2U, false, false);
	assert(relight_calls == FTTR_GARBLED_MAX + 1U);
	assert(ctx.garbled_relights == 1U);

	printf("test_garbled_relight_cap_and_reset (#499): passed (cap=%u)\n",
	       FTTR_GARBLED_MAX);
}

static void test_drift_control(void)
{
	struct fttr_onu *o;

	reset_sim(0x60002200U, FTTR_URX_AUTO);
	assert(zx201_olt_hw_init(&ctx) == 0);
	assert(zx201_olt_set_laser(&ctx, true) == 0);

	o = &ctx.onus[0];
	o->present = true;
	o->online = true;
	o->onu_id = 0U;
	o->eqd_bits = 200000U;
	o->eqd_adj = 1U;
	snprintf(o->sn, sizeof(o->sn), "ZTEG00000001");

	/* First tick opens window only */
	sim_drift_pos = (10U << 16) | 50U; /* avg_p = 5 >= lim(4) */
	sim_drift_neg = 0U;
	sim_onu_alarm = 0U;
	zx201_olt_drift_tick(&ctx);
	assert(o->drift_steps == 0U && o->eqd_bits == 200000U);

	/* Second tick without DOWi: increments drift_no_dowi, does NOT change EqD */
	now_us += 100000LL;
	zx201_olt_drift_tick(&ctx);
	assert(o->drift_steps == 0U && o->drift_no_dowi == 1U && o->eqd_bits == 200000U);

	/* With DOWi set: positive drift moves EqD by -L (-4 bits) */
	sim_onu_alarm = ZX201_URX_ALARM_DOWI;
	now_us += 100000LL;
	zx201_olt_drift_tick(&ctx);
	assert(o->drift_steps == 1U && o->drift_dowi == true);
	assert(o->drift_net == -4 && o->eqd_bits == 199996U);

	/* Negative drift with DOWi moves EqD by +L (+4 bits) */
	sim_drift_pos = 0U;
	sim_drift_neg = (10U << 16) | 60U; /* avg_n = 6 >= 4 */
	now_us += 100000LL;
	zx201_olt_drift_tick(&ctx);
	assert(o->drift_steps == 2U && o->drift_net == 0 && o->eqd_bits == 200000U);

	/* Bounding at +FTTR_DRIFT_MAX_NET (+64 bits) */
	for (int k = 0; k < 25; k++) {
		now_us += 100000LL;
		zx201_olt_drift_tick(&ctx);
	}
	assert(o->drift_net == FTTR_DRIFT_MAX_NET && o->drift_capped == true);
	assert(o->eqd_bits == 200000U + (uint32_t)FTTR_DRIFT_MAX_NET);

	printf("test_drift_control (#501): passed (steps=%u net=%+d capped=%d)\n",
	       o->drift_steps, o->drift_net, o->drift_capped);
}

static void test_omci_counters_and_local_fail(void)
{
	struct fttr_onu *o;
	struct zx201_omci_frame base;

	reset_sim(0x60002200U, FTTR_URX_AUTO);
	o = &ctx.onus[0];
	o->present = true;
	o->online = true;
	o->onu_id = 0U;
	o->omci_gem = 0U;
	o->state = ONU_STATE_O5_OPERATION;

	/* Local send failure during provisioning must NOT bump omci_timeouts or omci_loss */
	sim_tx_err = EAGAIN;
	assert(omci_olt_provision_onu(&ctx, o) == 0);
	for (unsigned int j = 0; j <= OMCI_RESENDS; j++) {
		assert(ctx.omci_tx.provision_attempts == j + 1U);
		assert(ctx.omci_tx.provision_errors == j + 1U);
		assert(ctx.omci_tx.last_errno == EAGAIN);
		assert(o->prov_sent == 0U);
		sim_usleep(OMCI_TIMEOUT_SLOW_MS * 1000U);
		assert(omci_olt_provision_tick(&ctx) == (j < OMCI_RESENDS));
	}
	assert(o->prov_phase == OMCI_PROV_IDLE);
	assert(o->omci_timeouts == 0U && o->omci_loss == 0U);

	/* Verify all 6 mutually exclusive omci_rx frame classes + FerroOS Alarm Notification */
	sim_tx_err = 0;
	memset(&base, 0, sizeof(base));
	base.tpid_be = htons(0x0701U);
	base.gem_be = htons(0U);
	base.dev_id = 0x0aU;
	base.trailer_len_be = htonl(0x00000028U);
	base.msg_type = 0x20U | 15U;
	base.me_class_be = htons(2U);

	sim_rx_err = EINTR;
	sim_rx_short = true;
	rxn = 8U;
	for (unsigned int i = 0; i < rxn; i++)
		rxq[i] = base;
	rxq[0].tpid_be = htons(0x86ddU);		/* other_tpid */
	rxq[1].dev_id = 0U;				/* bad_format */
	rxq[2].trailer_len_be = 0U;			/* bad_format */
	rxq[3].msg_type = OMCI_ACT_MIB_RESET;		/* non_response (AR=1 request) */
	rxq[4].msg_type = 0x10U;			/* non_response + FerroOS unsolicited alarm! */
	rxq[5].gem_be = htons(FTTR_MAX_ONUS);		/* unknown_gem */
	rxq[6].gem_be = htons(1U);			/* unknown_gem (absent ONU) */
	rxq[7].tc_id_be = htons(0x9999U);		/* valid response (unmatched) */

	o->alarms_dirty = false;
	omci_olt_handle_rx(&ctx);
	assert(!rxn && !ctx.omci_rx.socket_errors);
	assert(ctx.omci_rx.socket_frames == 9U);
	assert(ctx.omci_rx.short_frames == 1U);
	assert(ctx.omci_rx.other_tpid == 1U);
	assert(ctx.omci_rx.bad_format == 2U);
	assert(ctx.omci_rx.non_response == 2U);
	assert(ctx.omci_rx.unknown_gem == 2U);
	assert(ctx.omci_rx.responses == 1U);
	assert(ctx.omci_rx.provision_matches == 0U);
	assert(o->alarms_dirty == true);		/* FerroOS alarm preserved! */

	sim_rx_err = EIO;
	omci_olt_handle_rx(&ctx);
	assert(ctx.omci_rx.socket_errors == 1U);

	printf("test_omci_counters_and_local_fail (8d5beede/7c13c67b/4304a4b6): passed\n");
}

int main(void)
{
	test_urx_stock_default();
	test_urx_legacy_and_native();
	test_garbled_relight_cap_and_reset();
	test_drift_control();
	test_omci_counters_and_local_fail();
	omci_olt_cleanup(&ctx);
	printf("test_urx_stock: all passed\n");
	return 0;
}
