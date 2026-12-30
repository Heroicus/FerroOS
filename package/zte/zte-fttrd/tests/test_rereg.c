/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Host test for zte-fttrd slave reliability fixes:
 * - #558: MIB data sync == 0 probes ME 268 (data GEM port) before re-provisioning
 * - #564: lone slave wedged in O5 OMCI timeouts triggers bounded laser relock,
 *         while a second synced slave prevents laser disruption
 * - #569: fast offline detection on LOSI/LOFI/Dying-Gasp with explicit
 *         offline_why (no_signal / power_off) vs hung slave (other)
 * - #499: bring-up relock window & garbled-SN relight recovery
 * - 8d5beede/7c13c67b/4304a4b6: OMCI RX/TX counters, prov_sent isolation of
 *         local send failures, fresh TID on EBADF, sync_unanswered guard
 *
 * Build & run on host:
 *   cc -std=gnu11 -Wall -Wextra -Werror -I../src test_rereg.c -o test_rereg && ./test_rereg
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

static struct slave {
	bool here;
	uint8_t st;		/* 3, 4, 5: O3, O4, O5 */
	uint8_t id;
	uint8_t sn[8];
	bool cut;		/* its light does not arrive */
	bool gasp;		/* sends a dying gasp */
	bool hung;		/* sends bursts, but answers no OMCI */
	bool uncounted;		/* its bursts are not counted */
	uint32_t alm;		/* its alarm word while it is lit */
	uint16_t mute_me;	/* never answers requests for this ME */
	uint8_t sync;		/* MIB data sync it reports */
	uint8_t gem_res;	/* result of a Get on its GEM port (ME 268) */
	unsigned int resets;	/* MIB resets */
	unsigned int regs;
	int64_t said_us;	/* last PLOAMu */
	uint32_t det;		/* bursts counted since the last read */
} sl[2];

static struct fttr_ctx ctx;
static int64_t now_us;
static uint32_t regs[0xc0000];
static uint32_t urx_tcont[0x1000];
static uint32_t frames_us, sop, laser_restarts;
static struct zx201_omci_frame rxq[64];
static unsigned int rxn;
static bool cure_mute_on_relight;
static uint16_t fail_send_me;
static bool fail_send_short;
static struct zx201_omci_frame failed_send;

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
	frames_us += us;
	for (; frames_us >= 125U; frames_us -= 125U) {
		regs[ZX201_REG_DTX_SUPERCNT]++;
		for (int i = 0; i < 2; i++) {
			if (sl[i].st != 5U || sl[i].cut)
				continue;
			sop++;
			sl[i].det += !sl[i].uncounted;
		}
	}
	return 0;
}

static void ploamd(void)
{
	const uint32_t d0 = regs[ZX201_REG_PLOAMD_DATA0];
	const uint32_t d1 = regs[ZX201_REG_PLOAMD_DATA1];
	const uint32_t d2 = regs[ZX201_REG_PLOAMD_DATA2];
	const uint8_t sn[8] = {
		(uint8_t)d0, (uint8_t)(d1 >> 24), (uint8_t)(d1 >> 16), (uint8_t)(d1 >> 8),
		(uint8_t)d1, (uint8_t)(d2 >> 24), (uint8_t)(d2 >> 16), (uint8_t)(d2 >> 8)
	};

	for (int i = 0; i < 2; i++) {
		struct slave *s = &sl[i];

		if (((d0 >> 16) & 0xffU) == 0x03U && s->st == 3U && !memcmp(sn, s->sn, 8)) {
			s->id = (uint8_t)(d0 >> 8);
			s->st = 4;
		} else if (((d0 >> 16) & 0xffU) == 0x05U && s->st > 3U && (d0 >> 24) == s->id) {
			s->st = 3;
			s->said_us = now_us + 3000000;
		}
	}
}

static uint32_t ploamu(void)
{
	for (int i = 0; i < 2; i++) {
		struct slave *s = &sl[i];
		const uint8_t *n = s->sn;

		if (s->gasp && s->st == 5U && !(regs[ZX201_REG_URX_RXCFG] & (1U << 8))) {
			s->gasp = false;
			regs[ZX201_REG_UPPPFDT0] = ((uint32_t)s->id << 24) | 0x030000U;
			regs[ZX201_REG_UPPPFDT3] = 0x4010U;
			return 1U;
		}
		if (s->cut)
			continue;
		if (!s->here || !ctx.laser_on || (s->st != 3U && s->st != 4U) ||
		    now_us < s->said_us + 100000)
			continue;
		s->said_us = now_us;
		regs[ZX201_REG_UPPPFDT0] = (s->st == 4U ? (uint32_t)s->id << 24 : 0xff000000U) |
					   0x010000U | ((uint32_t)n[0] << 8) | n[1];
		regs[ZX201_REG_UPPPFDT1] = ((uint32_t)n[2] << 24) | ((uint32_t)n[3] << 16) |
					   ((uint32_t)n[4] << 8) | n[5];
		regs[ZX201_REG_UPPPFDT2] = ((uint32_t)n[6] << 24) | ((uint32_t)n[7] << 16);
		regs[ZX201_REG_UPPPFDT3] = s->st == 4U ? 0x4110U : 0x4410U;
		regs[ZX201_REG_UPPPFDT4] = 0x377905c3U;
		if (s->st == 4U) {
			s->st = 5;
			s->regs++;
		}
		return 1U;
	}
	return 0U;
}

static uint32_t urx_read(void)
{
	const uint32_t mem = (regs[ZX201_REG_URX_IND_CMD] >> 20) & 0xffU;
	const uint32_t a = regs[ZX201_REG_URX_IND_CMD] & 0xfffffU;

	if (mem == ZX201_URX_MEM_TCONT)
		return urx_tcont[a & 0xfffU];
	if (mem == ZX201_URX_MEM_ONU_ALARM) {
		for (int i = 0; i < 2; i++) {
			if (sl[i].st == 5U && a == sl[i].id)
				return sl[i].cut ? (ZX201_URX_ALARM_LOSI | ZX201_URX_ALARM_LOFI) :
				       (sl[i].alm | ZX201_URX_ALARM_DOWI);
		}
		return ZX201_URX_ALARM_LOSI;
	}
	if (mem != ZX201_URX_MEM_ONU_INFO)
		return 0;
	for (int i = 0; i < 2; i++) {
		if (sl[i].st == 5U &&
		    a == sl[i].id * ZX201_URX_ONU_INFO_WORDS + ZX201_URX_INFO_BURST) {
			uint32_t v = sl[i].det & 0xffffU;

			sl[i].det = 0;
			return v << 16;
		}
	}
	return 0;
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
		if (reg == ZX201_REG_PLOAMD_CTRL)
			ploamd();
		else if (reg == ZX201_REG_URX_GASP)
			regs[reg] &= ~val;
		else
			regs[reg] = val;
		if (reg == ZX201_REG_URX_IND_DATA0 &&
		    (regs[ZX201_REG_URX_IND_CMD] >> 20) == ZX201_URX_MEM_TCONT)
			urx_tcont[regs[ZX201_REG_URX_IND_CMD] & 0xfffU] = val;
		return 0;
	}
	switch (reg) {
	case ZX201_REG_DTX_IND_STA:
	case ZX201_REG_URX_IND_STA:
	case ZX201_REG_URSM_IND_STA:
	case ZX201_REG_DBA_CHS:
	case ZX201_REG_DBA_BWMST:
	case ZX201_REG_INNER_LINK:
		val = 1U;
		break;
	case ZX201_REG_CHIP_ID:
		val = 0x201d0001U;
		break;
	case ZX201_REG_DBA_CBAC:
		val = (regs[reg] & ~(1U << 8)) | (1U << 16);
		break;
	case ZX201_REG_URX_IND_DATA0:
		val = (regs[ZX201_REG_URX_IND_CMD] & ZX201_URX_IND_RD) ? urx_read() : regs[reg];
		break;
	case ZX201_REG_UPPPFDTS:
		val = ploamu();
		break;
	case ZX201_REG_UGTC_BURST_CNT:
		val = sop << 16;
		break;
	case ZX201_REG_URX_BIP_ERR:
		val = 0U;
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
	struct zx201_omci_frame f;

	(void)fd;
	(void)flags;
	assert(n == sizeof(f));
	memcpy(&f, buf, n);
	if (fail_send_me && ntohs(f.me_class_be) == fail_send_me) {
		failed_send = f;
		fail_send_me = 0;
		if (fail_send_short) {
			fail_send_short = false;
			return (ssize_t)n - 1;
		}
		errno = ENOBUFS;
		return -1;
	}
	for (int i = 0; i < 2; i++) {
		uint8_t act = f.msg_type & 0x1fU;
		uint16_t mc = ntohs(f.me_class_be);

		if (sl[i].st != 5U || sl[i].cut || ntohs(f.gem_be) != sl[i].id)
			continue;
		if (sl[i].hung)
			break;
		if (sl[i].mute_me && mc == sl[i].mute_me)
			break;
		assert(rxn < 64U);
		memset(f.content, 0, sizeof(f.content));
		if (act == 15U)
			sl[i].resets++;
		else if (act == 9U && mc == 2U)
			f.content[3] = sl[i].sync;
		else if (act == 9U && mc == 268U)
			f.content[0] = sl[i].gem_res;
		f.msg_type = 0x20U | act;
		rxq[rxn++] = f;
		break;
	}
	return (ssize_t)n;
}

static ssize_t sim_recv(int fd, void *buf, size_t n, int flags)
{
	(void)fd;
	(void)flags;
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

static void sim_globfree(glob_t *pglob)
{
	(void)pglob;
}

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
	if (fd == 99)
		return (ssize_t)count;
	return -1;
}

static int sim_close(int fd)
{
	(void)fd;
	return 0;
}

/* External stubs from zte_fttrd.c / ux3326.c */
void fttr_sync_datapath_sysfs(struct fttr_ctx *c, bool force) { (void)c; (void)force; }
void fttr_flush_onu_datapath(uint8_t onu_id) { (void)onu_id; }
void fttr_arm_prov_timer(void) {}
bool ux3326_sample_burst_rssi_dbm(struct fttr_ctx *c, double *out_dbm)
{
	(void)c;
	if (out_dbm)
		*out_dbm = -20.0;
	return true;
}

void fttr_schedule_relight(struct fttr_ctx *c, int ms)
{
	(void)c;
	(void)ms;
	laser_restarts++;
	if (cure_mute_on_relight) {
		cure_mute_on_relight = false;
		sl[0].mute_me = 0U;
		sl[0].sync = 1U;
	}
}

static void run(int sec)
{
	const int64_t end = now_us + (int64_t)sec * 1000000LL;
	int64_t poll = now_us, prov = now_us;
	static int64_t los;

	while (now_us < end) {
		sim_usleep(10000);
		omci_olt_handle_rx(&ctx);
		if (now_us >= los || now_us < los - 1000000) {
			zx201_olt_los_tick(&ctx);
			los = now_us + FTTR_LOS_SCAN_MS * 1000LL;
		}
		if (now_us >= prov) {
			(void)omci_olt_provision_tick(&ctx);
			prov = now_us + 250000;
		}
		if (now_us >= poll) {
			bool ranging = false;

			if (ctx.relight_pending)
				zx201_olt_relight_complete(&ctx);
			(void)zx201_olt_poll_ploam_and_ranging(&ctx);
			for (int i = 0; i < FTTR_MAX_ONUS; i++)
				ranging |= ctx.onus[i].present &&
					   ctx.onus[i].state == ONU_STATE_O4_RANGING;
			poll = now_us + (ranging ? 150000 : 2000000);
		}
	}
}

static void start(bool two_slaves)
{
	omci_olt_cleanup(&ctx);
	memset(&ctx, 0, sizeof(ctx));
	memset(sl, 0, sizeof(sl));
	memset(regs, 0, sizeof(regs));
	memset(urx_tcont, 0, sizeof(urx_tcont));
	rxn = 0;
	sop = 0;
	frames_us = 0;
	laser_restarts = 0;
	fail_send_me = 0;
	fail_send_short = false;
	now_us = 1000000000LL;
	for (int i = 0; i < 2; i++) {
		sl[i].st = 3;
		memcpy(sl[i].sn, "TEST\0\0\0", 8);
		sl[i].sn[7] = (uint8_t)(i + 1);
		sl[i].sync = 1U;
	}
	ctx.periph_fd = 3;
	ctx.omci_sock = 4;
	ctx.bosa.i2c_fd = -1;
	ctx.cfg.enabled = true;
	ctx.cfg.auto_auth = true;
	ctx.bosa.calibrated = true;
	ctx.hw_ready = true;
	ctx.laser_on = true;
	ctx.urx_2x = true;
	ctx.urx_prof = FTTR_URX_STOCK;
	sl[0].here = true;
	if (two_slaves) {
		run(60);
		assert(ctx.onus[0].state == ONU_STATE_OMCI_SYNCED);
		sl[1].here = true;
	}
}

static void hw_start(bool native)
{
	omci_olt_cleanup(&ctx);
	memset(&ctx, 0, sizeof(ctx));
	memset(sl, 0, sizeof(sl));
	memset(regs, 0, sizeof(regs));
	memset(urx_tcont, 0, sizeof(urx_tcont));
	rxn = 0;
	sop = 0;
	frames_us = 0;
	laser_restarts = 0;
	fail_send_me = 0;
	fail_send_short = false;
	now_us = 1000000000LL;
	for (int i = 0; i < 2; i++) {
		sl[i].st = 3;
		memcpy(sl[i].sn, "TEST\0\0\0", 8);
		sl[i].sn[7] = (uint8_t)(i + 1);
		sl[i].sync = 1U;
	}
	regs[ZX201_REG_PON_SERDES_RATE] = native ? 0x62002200U : 0x60002200U;
	regs[ZX201_REG_GREG_XGPON_SEL] = 0x02000254U;
	regs[ZX201_REG_URX_PON_201] = 0x07f907ffU;
	ctx.periph_fd = -1;
	ctx.omci_sock = 5;
	ctx.bosa.i2c_fd = -1;
	ctx.cfg.enabled = true;
	ctx.cfg.auto_auth = true;
	ctx.cfg.urx_profile = FTTR_URX_AUTO;
	ctx.cfg.drift_mode = FTTR_DRIFT_AUTO;
	ctx.cfg.drift_limit = FTTR_DRIFT_LIMIT;
	ctx.cfg.drift_interval_ms = FTTR_DRIFT_INTERVAL_MS;
	ctx.bosa.calibrated = true;
	assert(zx201_olt_hw_init(&ctx) == 0);
	assert(ctx.urx_2x == !native && ctx.urx_ind_ok);
	assert(ctx.urx_prof == (native ? FTTR_URX_AUTO : FTTR_URX_STOCK));
	assert(zx201_olt_set_laser(&ctx, true) == 0);
}

static void two_up(bool native)
{
	hw_start(native);
	for (int i = 0; i < 2; i++) {
		sl[i].here = true;
		run(60);
		assert(ctx.onus[i].state == ONU_STATE_OMCI_SYNCED && sl[i].regs == 1U);
	}
}

static int offline_after(int i, int max)
{
	const int64_t t0 = now_us;

	while (ctx.onus[i].online && now_us < t0 + (int64_t)max * 1000000LL)
		run(1);
	return (int)((now_us - t0) / 1000000);
}

static void trigger_gasp(int i)
{
	if (regs[ZX201_REG_URX_RXCFG] & (1U << 8))
		regs[ZX201_REG_URX_GASP] |= 1U << sl[i].id;
	else
		sl[i].gasp = true;
	run(2);
	assert(!sl[i].gasp && !regs[ZX201_REG_URX_GASP]);
}

/* #558: A slave that never counts its MIB data sync is provisioned once,
 * unless its data GEM port (ME 268) is gone.
 */
static void test_no_sync_count(void)
{
	start(true);
	sl[1].sync = 0;
	run(600);
	assert(ctx.onus[1].state == ONU_STATE_OMCI_SYNCED && sl[1].resets == 1U);
	assert(ctx.onus[1].mib_zero_logged && !ctx.onus[1].prov_tries);
	sl[1].gem_res = 2;		/* not supported: says nothing */
	run(600);
	assert(sl[1].resets == 1U);
	sl[1].gem_res = 5;		/* unknown instance */
	for (int i = 0; i < 600 && sl[1].resets == 1U; i++)
		run(1);
	assert(sl[1].resets == 2U);
	sl[1].gem_res = 0;
	run(600);
	assert(ctx.onus[1].state == ONU_STATE_OMCI_SYNCED && sl[1].resets == 2U);
	sl[1].gem_res = 5;
	run(3600);
	assert(sl[1].resets == 2U + FTTR_OMCI_MAX_TRIES);
	/* One that does count is still repaired at once */
	sl[1].gem_res = 0;
	sl[1].sync = 1;
	run(60);
	sl[1].sync = 0;
	run(20);
	assert(sl[1].resets == 3U + FTTR_OMCI_MAX_TRIES);
	assert(sl[1].regs == 1U && sl[0].regs == 1U && sl[0].resets == 1U && !laser_restarts);
	printf("no MIB data sync count (#558): passed\n");
}

/* #564: A lone slave whose OMCI stack wedges in O5: the laser is bounced and
 * it provisions again, resetting omci_relocks on OMCI_SYNCED.
 */
static void test_solo_omci_relock(void)
{
	start(false);
	sl[0].sync = 0U;
	sl[0].mute_me = 266U;
	cure_mute_on_relight = true;
	run(120);
	printf("solo OMCI wedge (#564): %u laser restart(s), state %u, timeouts %u\n",
	       laser_restarts, ctx.onus[0].state, ctx.onus[0].omci_timeouts);
	assert(laser_restarts == 1U);
	assert(ctx.onus[0].state == ONU_STATE_OMCI_SYNCED);
	assert(ctx.onus[0].omci_relocks == 0U);
	assert(ctx.onus[0].omci_timeouts == 0U);
}

/* #564: Permanently wedged lone slave must stop bouncing the laser after cap,
 * relock_reset clears the cap, and a second synced slave prevents laser relock.
 */
static void test_solo_omci_relock_bounds(void)
{
	start(false);
	sl[0].sync = 0U;
	sl[0].mute_me = 266U;
	cure_mute_on_relight = false;
	run(3600);
	printf("solo OMCI permanent wedge (#564): %u laser restart(s), omci_relocks %u\n",
	       laser_restarts, ctx.onus[0].omci_relocks);
	assert(laser_restarts <= FTTR_MAX_RELOCKS);
	assert(ctx.onus[0].omci_relocks == FTTR_MAX_RELOCKS);

	zx201_olt_relock_reset(&ctx);
	assert(ctx.onus[0].omci_relocks == 0U && ctx.relocks == 0U);

	start(true);
	sl[1].sync = 0U;
	sl[1].mute_me = 266U;
	cure_mute_on_relight = false;
	run(600);
	printf("dual ONU (one synced, one wedged) (#564): %u laser restart(s)\n",
	       laser_restarts);
	assert(laser_restarts == 0U);
	assert(ctx.onus[0].state == ONU_STATE_OMCI_SYNCED);
	assert(ctx.onus[1].omci_timeouts >= FTTR_REREG_TIMEOUTS);
}

/* #569: Fast offline detection on LOSI/LOFI/Dying-Gasp (both 2x stock and native) */
static void test_no_light(bool native)
{
	int t, t2;

	two_up(native);
	sl[1].cut = true;
	t = offline_after(1, 60);
	assert(t >= 5 && t <= 9 && ctx.onus[1].offline_why == FTTR_OFFLINE_SILENT);
	run(60);
	assert(ctx.onus[0].state == ONU_STATE_OMCI_SYNCED && sl[0].regs == 1U);
	sl[1].cut = false;
	sl[1].st = 3;
	run(60);
	assert(ctx.onus[1].state == ONU_STATE_OMCI_SYNCED && sl[1].regs == 2U);
	assert(ctx.onus[1].offline_why == FTTR_OFFLINE_OTHER && !laser_restarts);

	/* Brief flickers or alarm bits while bursts still arrive do not drop ONU */
	for (int n = 0; n < 20; n++) {
		sl[1].cut = true;
		run(1 + n % 3);
		sl[1].cut = false;
		run(1);
	}
	sl[1].alm = ZX201_URX_ALARM_LOSI | ZX201_URX_ALARM_LOFI;
	run(60);
	assert(ctx.onus[1].online && sl[1].regs == 2U);
	sl[1].alm = 0;
	run(5);

	/* Stale dying gasp followed by later cut -> no_signal; fresh gasp -> power_off */
	trigger_gasp(1);
	run(60);
	assert(ctx.onus[1].online && ctx.onus[1].gasp_mono);
	sl[1].cut = true;
	(void)offline_after(1, 60);
	assert(!ctx.onus[1].online && ctx.onus[1].offline_why == FTTR_OFFLINE_SILENT);
	sl[1].cut = false;
	sl[1].st = 3;
	run(60);
	assert(ctx.onus[1].online && !ctx.onus[1].gasp_mono);
	sl[1].cut = true;
	trigger_gasp(1);
	(void)offline_after(1, 60);
	assert(!ctx.onus[1].online && ctx.onus[1].offline_why == FTTR_OFFLINE_POWER);
	assert(ctx.onus[0].online && sl[0].regs == 1U && !laser_restarts);

	/* Last slave dark */
	sl[0].cut = true;
	t2 = offline_after(0, 60);
	assert(t2 >= 5 && t2 <= 9);

	/* Unarmed LOS + laser off disarms LOS */
	two_up(native);
	ctx.onus[1].los_armed = false;
	sl[1].cut = true;
	run(8);
	assert(ctx.onus[1].online);
	assert(ctx.onus[0].los_armed);
	assert(!zx201_olt_set_laser(&ctx, false) && !ctx.onus[0].los_armed);
	printf("no light (#569, %s receiver): offline after %d s\n",
	       native ? "native" : "2x stock", t);
}

/* #569: Hung slave (sends bursts, silent on OMCI) ages out with FTTR_OFFLINE_OTHER */
static void test_hung(bool native)
{
	int t;

	two_up(native);
	sl[1].hung = true;
	t = offline_after(1, 60);
	assert(t >= 29 && t <= 35 && ctx.onus[1].offline_why == FTTR_OFFLINE_OTHER);

	/* Dying gasp followed by hung slave still sending bursts -> OTHER */
	two_up(native);
	trigger_gasp(1);
	sl[1].hung = true;
	(void)offline_after(1, 60);
	assert(!ctx.onus[1].online && ctx.onus[1].offline_why == FTTR_OFFLINE_OTHER);

	/* Dark without armed alarm word: burst counter still identifies no_signal */
	two_up(native);
	ctx.onus[1].los_armed = false;
	sl[1].cut = true;
	(void)offline_after(1, 60);
	assert(!ctx.onus[1].online && ctx.onus[1].offline_why == FTTR_OFFLINE_SILENT);

	printf("hung slave (#569, %s receiver): offline after %d s\n",
	       native ? "native" : "2x stock", t);
}

/* 4304a4b6: Local OMCI send failures must not pollute omci_timeouts or omci_loss */
static void test_local_send_isolation(void)
{
	struct fttr_onu *o = &ctx.onus[0];

	start(false);
	run(60);
	assert(o->state == ONU_STATE_OMCI_SYNCED);
	omci_olt_handle_rx(&ctx);

	/* 1. Every send fails locally (ENOBUFS) -> omci_timeouts stays 0, errors counted */
	o->state = ONU_STATE_O5_OPERATION;
	o->omci_timeouts = 0;
	o->omci_loss = 0;
	const uint64_t err0 = ctx.omci_tx.provision_errors;
	fail_send_me = 2U;
	assert(omci_olt_provision_onu(&ctx, o) == 0);
	assert(!o->prov_sent && o->prov_phase == OMCI_PROV_RESET);
	/* Unsent request must ignore even a fabricated matching reply */
	{
		struct zx201_omci_frame fake = failed_send;
		fake.msg_type = 0x20U | (fake.msg_type & 0x1fU);
		memset(fake.content, 0, sizeof(fake.content));
		rxq[rxn++] = fake;
		omci_olt_handle_rx(&ctx);
		assert(o->prov_phase == OMCI_PROV_RESET);
	}
	for (unsigned int i = 0; i <= OMCI_RESENDS; i++) {
		if (i < OMCI_RESENDS)
			fail_send_me = 2U;
		sim_usleep(OMCI_TIMEOUT_SLOW_MS * 1000U);
		(void)omci_olt_provision_tick(&ctx);
	}
	assert(o->prov_phase == OMCI_PROV_IDLE);
	assert(o->omci_timeouts == 0U && o->omci_loss == 0U);
	assert(ctx.omci_tx.provision_errors == err0 + OMCI_RESENDS + 1U);
	assert(ctx.omci_tx.last_errno == ENOBUFS);

	/* 2. EBADF still reserves a fresh TID so a stale reply cannot match */
	uint16_t prev_tid = o->prov_tid;
	int saved_sock = ctx.omci_sock;
	ctx.omci_sock = -1;
	assert(omci_olt_provision_onu(&ctx, o) == 0);
	ctx.omci_sock = saved_sock;
	assert(o->prov_tid != prev_tid && !o->prov_sent && ctx.omci_tx.last_errno == EBADF);
	o->prov_phase = OMCI_PROV_IDLE;

	/* 3. Short write maps to -EIO and does not increment sync_unanswered */
	o->state = ONU_STATE_OMCI_SYNCED;
	o->telemetry_turn = 3U;
	o->sync_unanswered = 0U;
	fail_send_me = 2U;
	fail_send_short = true;
	assert(omci_olt_poll_onu_telemetry(&ctx, o) == -EIO);
	assert(o->sync_unanswered == 0U);

	/* 4. Real unanswered ME 2 poll increments sync_unanswered, local fail does not */
	sl[0].mute_me = 2U;
	o->telemetry_turn = 3U;
	assert(omci_olt_poll_onu_telemetry(&ctx, o) == 0);
	assert(o->sync_unanswered == 1U);
	sl[0].mute_me = 0U;
	o->telemetry_turn = 3U;
	fail_send_me = 2U;
	assert(omci_olt_poll_onu_telemetry(&ctx, o) == -ENOBUFS);
	assert(o->sync_unanswered == 1U);
	o->telemetry_turn = 3U;
	assert(omci_olt_poll_onu_telemetry(&ctx, o) == 0);
	assert(o->sync_unanswered == 2U);
	omci_olt_handle_rx(&ctx);
	assert(o->sync_unanswered == 0U && o->omci_loss == 1U);

	printf("local OMCI send isolation (4304a4b6): passed\n");
}

int main(void)
{
	test_no_sync_count();
	test_solo_omci_relock();
	test_solo_omci_relock_bounds();
	test_no_light(false);
	test_no_light(true);
	test_hung(false);
	test_hung(true);
	test_local_send_isolation();
	omci_olt_cleanup(&ctx);
	printf("test_rereg: all passed\n");
	return 0;
}
