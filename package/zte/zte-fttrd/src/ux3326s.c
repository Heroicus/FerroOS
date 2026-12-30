// SPDX-License-Identifier: GPL-2.0-only
/*
 * UX3326S backend for zte-fttrd.
 *
 * G100S-17N3 / G100P-17N6 ships a 5744-byte bob_ux3326s.bin in the JFFS2
 * "parameter tags" partition, not the 1344-byte bob_ux3326.bin understood by
 * ux3326.c. The UX3326S also has a different register page layout and needs
 * the 0x7B..0x7E unlock sequence before its chip ID is visible.
 *
 * Hardened per upstream #384/#499 while preserving FerroOS laser interlock
 * (zx201_olt_set_laser() via fttr_ctrl + DTX_TX_CFG, never raw 0x004400):
 * - 200ms pull-low + 50ms release GPIO6 (RST_N) hardware reset
 * - 5ms pre-latch wait before 0x90 BIT3 latch pulse
 * - readback verification (s_verify) of LUT pages, Page 0x80 and Lower A2
 * - 0x2c..0x53 coefficient zero-check after load & POR / I2C fault recovery
 * - SFF-8472 rx_raw DDM decoding into b->rx_power_dbm
 * - root-private 0700 /var/run/zte-fttrd calibration cache
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/i2c-dev.h>
#include <linux/i2c.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#include "zte_fttrd.h"

#define S_BLOB_SIZE		UX3326S_CAL_SIZE
#define S_BLOB_CRC_LEN		(S_BLOB_SIZE - 4U)
#define S_ADDR			UX3326_I2C_ADDR
#define S_REG_COEFF		0x2cU	/* 0x2c..0x53 calibration coefficients */
#define S_COEFF_LEN		40U
#define S_REG_DDM		0x6dU	/* temp, vcc, bias, tx, rx: BE16 each */
#define S_DDM_LEN		10U
#define S_REG_PASSWD0		0x7bU
#define S_REG_PAGE_SEL		0x7fU
#define S_PAGE_MAIN		0x80U
#define S_REG_P80_LATCH		0x90U
#define S_LATCH_BIT		0x08U
#define S_REG_P80_CHIP_ID	0xc4U
#define S_CHIP_ID		"UX3326S"
#define S_CHIP_ID_LEN		7U

#define S_OFF_LOWER_A2		0x0100U
#define S_LEN_LOWER_A2		108U
#define S_OFF_PAGE80		0x0200U
#define S_LEN_PAGE80		44U
#define S_OFF_MOD_LUT		0x0b00U
#define S_MOD_LUT_LEN		84U

#define S_BYTE_MS		1U
#define S_PAGE_MS		5U
/* stock bob_init: reset held 200 ms, then 50 ms before the first access */
#define S_RESET_LOW_MS		200U
#define S_RESET_HIGH_MS		50U
#define S_MAX_RELOADS		3U
#define S_I2C_FAULT_POLLS	3U

#define S_CACHE_PATH		UX3326_CAL_DIR "/bob_ux3326s.bin"
#define S_CACHE_TMP		UX3326_CAL_DIR "/bob_ux3326s.bin.tmp"

static const uint8_t s_unlock_passwd[4] = { 0x66U, 0x99U, 0x55U, 0xaaU };

/* LUT pages in the order the stock driver writes them */
static const struct {
	uint8_t page;
	uint16_t off;
	uint8_t count;
	uint8_t bits;
} s_luts[] = {
	{ 0x81U, 0x0a00U, 84U, 10U },
	{ 0x82U, 0x0b00U, 84U, 10U },
	{ 0x83U, 0x0d00U, 42U, 10U },
	{ 0x84U, 0x0c00U, 42U, 10U },
	{ 0x85U, 0x0f00U, 42U, 6U },
};

static void s_sleep_ms(unsigned int ms)
{
	struct timespec ts = {
		.tv_sec = ms / 1000U,
		.tv_nsec = (long)(ms % 1000U) * 1000000L,
	};

	while (nanosleep(&ts, &ts) == -1 && errno == EINTR)
		;
}

static uint32_t s_crc32_le(const uint8_t *buf, size_t len)
{
	uint32_t crc = 0xffffffffU;

	for (size_t i = 0; i < len; i++) {
		crc ^= buf[i];
		for (int b = 0; b < 8; b++)
			crc = (crc >> 1) ^ ((crc & 1U) ? 0xedb88320U : 0U);
	}
	return ~crc;
}

/*
 * Stock filedata_to_reg10bit/6bit: take the low 10 (or 6, from the low byte)
 * bits of each big-endian word and pack them MSB first with no gaps.
 */
static size_t s_pack(const uint8_t *src, uint8_t *dst, size_t count,
		     unsigned int bits)
{
	uint32_t acc = 0U;
	unsigned int have = 0U;
	size_t out = 0U;

	for (size_t i = 0U; i < count; i++) {
		uint32_t v = ((uint32_t)src[2U * i] << 8) |
			     (uint32_t)src[2U * i + 1U];

		acc = (acc << bits) | (v & ((1U << bits) - 1U));
		have += bits;
		while (have >= 8U) {
			have -= 8U;
			dst[out++] = (uint8_t)(acc >> have);
			acc = (have == 0U) ? 0U : (acc & ((1U << have) - 1U));
		}
	}
	if (have > 0U)
		dst[out++] = (uint8_t)((acc << (8U - have)) & 0xffU);
	return out;
}

static bool s_all(const uint8_t *p, size_t len, uint8_t v)
{
	for (size_t i = 0U; i < len; i++) {
		if (p[i] != v)
			return false;
	}
	return true;
}

static const char *s_cal_problem(const struct ux3326_ctx *b)
{
	const uint8_t *last = &b->cal_buf[S_OFF_MOD_LUT + 2U * (S_MOD_LUT_LEN - 1U)];

	if (!b->cal_loaded)
		return "not loaded";
	if (s_all(&b->cal_buf[S_OFF_LOWER_A2 + S_REG_COEFF], S_COEFF_LEN, 0U))
		return "no calibration coefficients";
	if (last[0] == 0U && last[1] == 0U)
		return "modulation LUT incomplete (stock ux3326s_proc would extrapolate it)";
	return NULL;
}

static int s_i2c_read_reg(int fd, uint8_t reg, uint8_t *val)
{
	struct i2c_msg msgs[2] = {
		{ .addr = S_ADDR, .flags = 0, .len = 1, .buf = &reg },
		{ .addr = S_ADDR, .flags = I2C_M_RD, .len = 1, .buf = val },
	};
	struct i2c_rdwr_ioctl_data data = { .msgs = msgs, .nmsgs = 2 };

	return ioctl(fd, I2C_RDWR, &data) < 0 ? -errno : 0;
}

static int s_i2c_read_block(int fd, uint8_t reg, uint8_t *buf, size_t len)
{
	size_t off = 0U;

	/* ZX279133 I2C FIFO is 32 bytes; keep each transfer below it. */
	while (off < len) {
		uint8_t r = (uint8_t)(reg + off);
		size_t chunk = len - off;
		struct i2c_msg msgs[2];
		struct i2c_rdwr_ioctl_data data;

		if (chunk > 16U)
			chunk = 16U;
		msgs[0].addr = S_ADDR;
		msgs[0].flags = 0;
		msgs[0].len = 1;
		msgs[0].buf = &r;
		msgs[1].addr = S_ADDR;
		msgs[1].flags = I2C_M_RD;
		msgs[1].len = (uint16_t)chunk;
		msgs[1].buf = buf + off;
		data.msgs = msgs;
		data.nmsgs = 2U;
		if (ioctl(fd, I2C_RDWR, &data) < 0)
			return -errno;
		off += chunk;
	}
	return 0;
}

static int s_i2c_write_reg(int fd, uint8_t reg, uint8_t val, unsigned int ms)
{
	uint8_t frame[2] = { reg, val };
	struct i2c_msg msg = {
		.addr = S_ADDR, .flags = 0, .len = 2, .buf = frame,
	};
	struct i2c_rdwr_ioctl_data data = { .msgs = &msg, .nmsgs = 1 };

	if (ioctl(fd, I2C_RDWR, &data) < 0)
		return -errno;
	if (ms)
		s_sleep_ms(ms);
	return 0;
}

static int s_select_page(int fd, uint8_t page)
{
	return s_i2c_write_reg(fd, S_REG_PAGE_SEL, page, S_PAGE_MS);
}

static int s_write_seq(int fd, uint8_t start, const uint8_t *buf, size_t len)
{
	for (size_t i = 0U; i < len; i++) {
		int rc = s_i2c_write_reg(fd, (uint8_t)(start + i), buf[i], S_BYTE_MS);

		if (rc < 0)
			return rc;
	}
	return 0;
}

static bool s_blob_valid(const uint8_t *blob, uint32_t *crc_out)
{
	uint32_t stored = (uint32_t)blob[S_BLOB_CRC_LEN] |
			  ((uint32_t)blob[S_BLOB_CRC_LEN + 1U] << 8) |
			  ((uint32_t)blob[S_BLOB_CRC_LEN + 2U] << 16) |
			  ((uint32_t)blob[S_BLOB_CRC_LEN + 3U] << 24);

	if (s_crc32_le(blob, S_BLOB_CRC_LEN) != stored)
		return false;
	if (crc_out)
		*crc_out = stored;
	return true;
}

static int s_try_read_file(const char *path, uint8_t *blob, bool cache_tmp)
{
	bool own_cache = strcmp(path, S_CACHE_PATH) == 0;
	int fd = ux3326_open_cal_file(path, own_cache);
	ssize_t n;

	if (fd < 0)
		return -ENOENT;
	n = read(fd, blob, S_BLOB_SIZE);
	close(fd);
	if (n != (ssize_t)S_BLOB_SIZE || !s_blob_valid(blob, NULL))
		return -EINVAL;
	if (cache_tmp)
		ux3326_cache_cal_buf(S_CACHE_PATH, S_CACHE_TMP, blob, S_BLOB_SIZE);
	return 0;
}

static bool s_find_mtd(const char *want, char *dev, size_t dev_sz, int *idx_out)
{
	FILE *fp = fopen("/proc/mtd", "r");
	char line[256];

	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp)) {
		char *colon = strchr(line, ':');
		char *q1 = colon ? strchr(colon, '"') : NULL;
		char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;

		if (!colon || strncmp(line, "mtd", 3) != 0 || !q2)
			continue;
		*q2 = '\0';
		*colon = '\0';
		if (strcasecmp(q1 + 1, want) == 0) {
			char *endp = NULL;
			long idx = strtol(line + 3, &endp, 10);

			if (endp && *endp == '\0' && idx >= 0 && idx <= 255) {
				snprintf(dev, dev_sz, "/dev/mtdblock%ld", idx);
				if (idx_out)
					*idx_out = (int)idx;
				fclose(fp);
				return true;
			}
		}
	}
	fclose(fp);
	return false;
}

static int s_load_blob(uint8_t *blob)
{
	static const char * const direct[] = {
		S_CACHE_PATH,
		"/etc/zte/bob_ux3326s.bin",
		"/lib/firmware/zte/bob_ux3326s.bin",
		"/tagparam/bob_ux3326s.bin",
		"/tagparam/BOB_UX3326S.bin",
		"/tagparam/bob/bob_ux3326s.bin",
		"/userconfig/bob_ux3326s.bin",
		NULL
	};
	static const char * const mtd_parts[] = {
		"parameter tags", "parameter_tags", "tagparam", "usercfg", NULL
	};
	static const char * const rel[] = {
		"bob_ux3326s.bin",
		"BOB_UX3326S.bin",
		"bob/bob_ux3326s.bin",
		"bob/BOB_UX3326S.bin",
		NULL
	};

	for (int i = 0; direct[i]; i++) {
		if (s_try_read_file(direct[i], blob, i != 0) == 0)
			return 0;
	}

	for (int p = 0; mtd_parts[p]; p++) {
		char blk[64], mnt[96], src[96];
		struct stat st;
		int idx = -1;

		if (!s_find_mtd(mtd_parts[p], blk, sizeof(blk), &idx) || idx < 0)
			continue;

		snprintf(mnt, sizeof(mnt), "%s/cal-mnt-s-%d",
			 ux3326_cal_dir_ok() ? UX3326_CAL_DIR : "/tmp", (int)getpid());
		if (mkdir(mnt, 0700) != 0 && errno != EEXIST)
			continue;
		if (stat(blk, &st) != 0)
			(void)mknod(blk, S_IFBLK | 0600, makedev(31, (unsigned int)idx));
		snprintf(src, sizeof(src), "mtd:%s", mtd_parts[p]);
		if (mount(blk, mnt, "jffs2", MS_RDONLY, NULL) != 0 &&
		    mount(src, mnt, "jffs2", MS_RDONLY, NULL) != 0) {
			(void)rmdir(mnt);
			continue;
		}
		for (int i = 0; rel[i]; i++) {
			char fp[256];

			snprintf(fp, sizeof(fp), "%s/%s", mnt, rel[i]);
			if (s_try_read_file(fp, blob, true) == 0) {
				(void)umount(mnt);
				(void)rmdir(mnt);
				return 0;
			}
		}
		(void)umount(mnt);
		(void)rmdir(mnt);
	}
	return -ENOENT;
}

static void s_hw_reset(struct fttr_ctx *ctx)
{
	if (ctx->periph_fd < 0)
		return;
	(void)zx201_reg_write(ctx, ZX201_REG_GPIO_OUT, 0U);
	s_sleep_ms(S_RESET_LOW_MS);
	(void)zx201_reg_write(ctx, ZX201_REG_GPIO_OUT, ZX201_UX3326_RST_N_BIT);
	s_sleep_ms(S_RESET_HIGH_MS);
}

/* Unlock, select page 0x80 and check the chip ID, as stock bob_init does */
static int s_unlock(struct ux3326_ctx *b, int fd)
{
	uint8_t id[S_CHIP_ID_LEN];
	int rc;

	b->id_ok = false;
	for (size_t i = 0U; i < sizeof(s_unlock_passwd); i++) {
		rc = s_i2c_write_reg(fd, (uint8_t)(S_REG_PASSWD0 + i),
				     s_unlock_passwd[i], S_BYTE_MS);
		if (rc < 0)
			return rc;
	}
	rc = s_select_page(fd, S_PAGE_MAIN);
	if (rc == 0)
		rc = s_i2c_read_block(fd, S_REG_P80_CHIP_ID, id, sizeof(id));
	if (rc < 0)
		return rc;
	if (memcmp(id, S_CHIP_ID, S_CHIP_ID_LEN) != 0) {
		char shown[S_CHIP_ID_LEN + 1];

		for (size_t i = 0U; i < S_CHIP_ID_LEN; i++)
			shown[i] = (id[i] >= 0x20U && id[i] < 0x7fU) ? (char)id[i] : '.';
		shown[S_CHIP_ID_LEN] = '\0';
		fttr_log_info("ux3326s: page 0x80 0xc4 reads \"%s\", not \"%s\"\n",
			      shown, S_CHIP_ID);
		return -ENODEV;
	}
	b->id_ok = true;
	return 0;
}

/* Bytes that did not read back as written; the last byte only counts used bits */
static int s_verify(struct ux3326_ctx *b, int fd, uint8_t page, uint8_t reg,
		    const uint8_t *want, size_t len, uint8_t last_mask)
{
	uint8_t got[128];
	unsigned int bad = 0U;
	int rc;

	if (len > sizeof(got))
		return -EINVAL;
	rc = s_i2c_read_block(fd, reg, got, len);
	if (rc < 0)
		return rc;
	for (size_t i = 0U; i < len; i++) {
		uint8_t m = (i + 1U == len) ? last_mask : 0xffU;

		if ((got[i] & m) == (want[i] & m))
			continue;
		if (bad < 4U)
			fttr_log_err("ux3326s: page 0x%02x reg 0x%02x reads 0x%02x, wrote 0x%02x\n",
				     page, (unsigned int)(reg + i), got[i], want[i]);
		bad++;
	}
	b->verify_errors += bad;
	return (int)bad;
}

/*
 * Load every table in stock order, read each back and commit with the 0x90
 * BIT3 latch. LUT pages hold only data and must read back cleanly; page 0x80
 * and lower A2 also hold control/status bits so mismatches are logged and
 * counted without blocking valid init.
 */
static int s_program(struct fttr_ctx *ctx, int fd)
{
	struct ux3326_ctx *b = &ctx->bosa;
	const uint8_t *blob = b->cal_buf;
	uint8_t packed[sizeof(s_luts) / sizeof(s_luts[0])][112];
	size_t plen[sizeof(s_luts) / sizeof(s_luts[0])];
	uint8_t coeff[S_COEFF_LEN];
	uint8_t reg90 = 0U;
	int rc, bad;

	b->calibrated = false;
	b->verify_errors = 0U;
	if (fd < 0 || !b->cal_loaded || b->cal_rejected)
		return -EINVAL;

	/* Never upload LUTs while the 1490nm laser can still be on (FerroOS fttr_ctrl gate). */
	if (zx201_olt_set_laser(ctx, false) < 0) {
		fttr_log_err("ux3326s laser-off guard failed\n");
		return -EIO;
	}

	for (size_t t = 0U; t < sizeof(s_luts) / sizeof(s_luts[0]); t++) {
		size_t want = ((size_t)s_luts[t].count * s_luts[t].bits + 7U) / 8U;

		if (want > sizeof(packed[t]))
			return -EINVAL;
		plen[t] = s_pack(blob + s_luts[t].off, packed[t],
				 s_luts[t].count, s_luts[t].bits);
		if (plen[t] != want)
			return -EINVAL;
	}

	rc = s_unlock(b, fd);
	if (rc < 0)
		return rc;

	for (size_t t = 0U; t < sizeof(s_luts) / sizeof(s_luts[0]); t++) {
		unsigned int used = ((unsigned int)s_luts[t].count * s_luts[t].bits) % 8U;
		uint8_t mask = used ? (uint8_t)(0xffU << (8U - used)) : 0xffU;

		rc = s_select_page(fd, s_luts[t].page);
		if (rc == 0)
			rc = s_write_seq(fd, 0x80U, packed[t], plen[t]);
		if (rc < 0) {
			fttr_log_err("ux3326s LUT page 0x%02x write failed (%d)\n",
				     s_luts[t].page, rc);
			return rc;
		}
		if (s_luts[t].page >= 0x84U)
			s_sleep_ms(S_PAGE_MS);
		bad = s_verify(b, fd, s_luts[t].page, 0x80U, packed[t], plen[t], mask);
		if (bad != 0) {
			fttr_log_err("ux3326s: LUT page 0x%02x readback mismatch (%d)\n",
				     s_luts[t].page, bad);
			return bad < 0 ? bad : -EIO;
		}
	}

	rc = s_select_page(fd, S_PAGE_MAIN);
	if (rc == 0)
		rc = s_write_seq(fd, 0x80U, blob + S_OFF_PAGE80, S_LEN_PAGE80);
	if (rc < 0)
		return rc;
	bad = s_verify(b, fd, S_PAGE_MAIN, 0x80U, blob + S_OFF_PAGE80,
		       S_LEN_PAGE80, 0xffU);
	if (bad < 0)
		return bad;

	rc = s_select_page(fd, S_PAGE_MAIN);
	if (rc == 0)
		rc = s_write_seq(fd, 0x00U, blob + S_OFF_LOWER_A2, S_LEN_LOWER_A2);
	if (rc < 0)
		return rc;
	bad = s_verify(b, fd, 0x00U, 0x00U, blob + S_OFF_LOWER_A2,
		       S_LEN_LOWER_A2, 0xffU);
	if (bad < 0)
		return bad;

	/* stock init_UX3326S: 5ms pre-latch wait, page 0x80, pulse 0x90 BIT3 */
	s_sleep_ms(S_PAGE_MS);
	if (s_select_page(fd, S_PAGE_MAIN) < 0) {
		fttr_log_err("ux3326s latch page select failed\n");
		return -EIO;
	}
	if (s_i2c_read_reg(fd, S_REG_P80_LATCH, &reg90) < 0) {
		fttr_log_err("ux3326s latch read failed\n");
		return -EIO;
	}
	s_sleep_ms(S_PAGE_MS);
	if (s_i2c_write_reg(fd, S_REG_P80_LATCH,
			    (uint8_t)(reg90 | S_LATCH_BIT), S_PAGE_MS) < 0 ||
	    s_i2c_write_reg(fd, S_REG_P80_LATCH,
			    (uint8_t)(reg90 & (uint8_t)~S_LATCH_BIT), S_PAGE_MS) < 0) {
		fttr_log_err("ux3326s latch write failed\n");
		return -EIO;
	}

	/* Coefficients at 0x2c..0x53 are what poll watches: they must be non-zero now */
	rc = s_i2c_read_block(fd, S_REG_COEFF, coeff, sizeof(coeff));
	if (rc < 0)
		return rc;
	if (s_all(coeff, sizeof(coeff), 0U)) {
		fttr_log_err("ux3326s: coefficients at 0x2c read 0 after load\n");
		return -EIO;
	}

	b->last_lut_idx = -1;
	b->calibrated = true;
	return 0;
}

static bool s_decode_ddm(const uint8_t raw[S_DDM_LEN], struct ux3326_ctx *b)
{
	uint16_t vcc_raw, bias_raw, tx_raw, rx_raw;
	int16_t temp_raw;

	if (s_all(raw, S_DDM_LEN, 0xffU))
		return false;
	temp_raw = (int16_t)(((uint16_t)raw[0] << 8) | raw[1]);
	vcc_raw = (uint16_t)(((uint16_t)raw[2] << 8) | raw[3]);
	bias_raw = (uint16_t)(((uint16_t)raw[4] << 8) | raw[5]);
	tx_raw = (uint16_t)(((uint16_t)raw[6] << 8) | raw[7]);
	rx_raw = (uint16_t)(((uint16_t)raw[8] << 8) | raw[9]);

	b->temp_c = (double)temp_raw / 256.0;
	b->vcc_v = (double)vcc_raw * 0.0001;
	b->bias_ma = (double)bias_raw / 500.0;
	b->tx_power_dbm = ux3326_raw01uw_to_dbm(tx_raw);
	b->rx_power_dbm = ux3326_raw01uw_to_dbm(rx_raw);
	return true;
}

static void s_sample_ddm(struct ux3326_ctx *b)
{
	uint8_t raw[S_DDM_LEN];

	if (b->i2c_fd < 0 || !b->calibrated)
		return;
	if (s_i2c_read_block(b->i2c_fd, S_REG_DDM, raw, sizeof(raw)) == 0)
		(void)s_decode_ddm(raw, b);
}

/*
 * Laser off, BOSA reset and every table loaded again; the laser comes back
 * only if that succeeded and relight is set. After S_MAX_RELOADS the laser
 * stays off until the daemon is restarted. Returns true once loaded.
 */
static bool s_reload(struct fttr_ctx *ctx, bool relight, const char *why)
{
	struct ux3326_ctx *b = &ctx->bosa;

	b->por_hits = 0U;
	if (zx201_olt_set_laser(ctx, false) < 0) {
		b->calibrated = false;
		zx201_olt_drop_onus(ctx);
		fttr_sync_datapath_sysfs(ctx, true);
		fttr_log_err("ux3326s %s: laser-off guard failed; refusing reset\n", why);
		return false;
	}
	/* Downstream goes dark for reset + I2C reload (~800 ms): drop ONUs now
	 * so no phantom-online slots remain with disarmed fast LOS detection.
	 */
	zx201_olt_drop_onus(ctx);
	fttr_sync_datapath_sysfs(ctx, true);
	if (++b->reloads > S_MAX_RELOADS) {
		b->calibrated = false;
		b->i2c_fault = false;
		b->i2c_fault_lit = false;
		fttr_log_err("ux3326s %s again; laser stays off until restart\n", why);
		return false;
	}
	fttr_log_err("ux3326s %s; reloading with the laser off (%u)\n",
		     why, b->reloads);
	s_hw_reset(ctx);
	if (s_program(ctx, b->i2c_fd) != 0) {
		b->calibrated = false;
		fttr_log_err("ux3326s reload failed; laser stays off\n");
		return false;
	}
	b->calibrated = true;
	b->i2c_fault_lit = false;
	if (relight) {
		/* Slaves lost the downstream: fresh start, not a relock */
		zx201_olt_relock_reset(ctx);
		(void)zx201_olt_set_laser(ctx, true);
	}
	return true;
}

static void s_i2c_fault(struct fttr_ctx *ctx)
{
	struct ux3326_ctx *b = &ctx->bosa;

	b->i2c_fault = true;
	b->i2c_fault_lit = ctx->laser_on;
	b->calibrated = false;
	b->por_hits = 0U;
	zx201_olt_drop_onus(ctx);
	fttr_sync_datapath_sysfs(ctx, true);
	if (zx201_olt_set_laser(ctx, false) == 0) {
		fttr_log_err("ux3326s: no I2C answer in %u polls in a row; BoB fault, "
			     "laser off until it answers and is loaded again\n", b->i2c_fails);
		s_hw_reset(ctx);
	} else {
		fttr_log_err("ux3326s: no I2C answer in %u polls in a row; laser-off guard "
			     "failed, skipping reset\n", b->i2c_fails);
	}
}

/*
 * Poll DDM and monitor 0x2c..0x53 calibration coefficients for brown-out POR
 * (all zeros on two consecutive polls) or persistent I2C fault (3 failed polls).
 */
void ux3326s_poll_ddm(struct fttr_ctx *ctx)
{
	struct ux3326_ctx *b = &ctx->bosa;
	uint8_t coeff[S_COEFF_LEN];

	if (b->i2c_fd < 0)
		return;
	s_sample_ddm(b);
	if (!b->calibrated && !b->i2c_fault)
		return;
	if (s_i2c_read_block(b->i2c_fd, S_REG_COEFF, coeff, sizeof(coeff)) != 0) {
		if (b->i2c_fault || ++b->i2c_fails < S_I2C_FAULT_POLLS)
			return;
		s_i2c_fault(ctx);
		return;
	}
	b->i2c_fails = 0U;
	if (b->i2c_fault) {
		b->i2c_fault = false;
		fttr_log_info("ux3326s answers on I2C again\n");
		if (!s_reload(ctx, b->i2c_fault_lit && ctx->hw_ready && ctx->cfg.enabled,
			      "came back from an I2C fault") &&
		    b->reloads <= S_MAX_RELOADS)
			b->i2c_fault = true;
		return;
	}
	if (!s_all(coeff, sizeof(coeff), 0U)) {
		b->por_hits = 0U;
		return;
	}
	if (++b->por_hits < 2U)
		return;
	(void)s_reload(ctx, ctx->laser_on, "lost its calibration");
}

/*
 * Return 1 when the UX3326S backend handled init, 0 when no 5744-byte stock
 * blob was found or the chip probe did not match "UX3326S" (fall back to the
 * legacy UX3326 path), <0 on a hard error after UX3326S was identified.
 */
int ux3326s_try_init(struct fttr_ctx *ctx)
{
	struct ux3326_ctx *b = &ctx->bosa;
	const char *problem;
	uint32_t crc = 0U;
	char dev[32];
	int fd, rc;

	if (b->i2c_bus < 0)
		return 0;
	if (s_load_blob(b->cal_buf) != 0) {
		fttr_log_info("ux3326s stock 5744B blob not found\n");
		return 0;
	}
	s_blob_valid(b->cal_buf, &crc);
	b->cal_loaded = true;
	b->cal_crc32 = crc;
	b->calibrated = false;
	b->id_ok = false;
	b->cal_rejected = false;
	b->por_hits = 0U;
	b->i2c_fails = 0U;
	b->i2c_fault = false;
	b->i2c_fault_lit = false;
	b->reloads = 0U;
	b->verify_errors = 0U;
	b->rx_power_dbm = -40.0;
	fttr_log_info("ux3326s blob loaded, crc32=0x%08x\n", crc);

	problem = s_cal_problem(b);
	if (problem) {
		b->cal_rejected = true;
		b->is_ux3326s = true;
		fttr_log_err("ux3326s: bob_ux3326s.bin is not usable: %s; laser stays off\n",
			     problem);
		return 1;
	}

	/* Ensure 1490nm laser is off before hardware-resetting the BOSA */
	if (zx201_olt_set_laser(ctx, false) < 0) {
		fttr_log_err("ux3326s: laser-off guard failed before reset; BOSA left alone\n");
		return -EIO;
	}
	s_hw_reset(ctx);

	snprintf(dev, sizeof(dev), "/dev/i2c-%d", b->i2c_bus);
	fd = open(dev, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fttr_log_err("ux3326s open %s failed: %s\n",
			     dev, strerror(errno));
		return -errno;
	}

	rc = s_unlock(b, fd);
	if (rc == -ENODEV) {
		close(fd);
		b->cal_loaded = false;
		b->cal_crc32 = 0U;
		return 0;	/* not an S part: let the legacy UX3326 path try */
	}
	if (rc < 0) {
		fttr_log_err("ux3326s unlock on %s failed (%d); laser stays off\n",
			     dev, rc);
		close(fd);
		return rc;
	}

	rc = s_program(ctx, fd);
	if (rc < 0) {
		close(fd);
		return rc;
	}
	b->i2c_fd = fd;
	b->is_ux3326s = true;
	b->olt_rx_supported = false;
	b->tx_power_dbm = -40.0;
	b->rx_power_dbm = -40.0;
	s_sample_ddm(b);
	fttr_log_info("ux3326s calibrated from 5744B stock blob on %s (crc32=0x%08x, verify_errors=%u)\n",
		      dev, b->cal_crc32, b->verify_errors);
	return 1;
}
