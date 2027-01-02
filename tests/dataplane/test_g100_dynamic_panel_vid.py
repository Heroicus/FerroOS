# SPDX-License-Identifier: GPL-2.0-only
"""Verify Patch 212 runtime G100S/G100P-17N3 panel alignment from live /chosen/bootargs vid=."""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lima_kbuild import LIMA_VM, lima_build

ROOT = Path(__file__).resolve().parents[2]
PATCHES = ROOT / "target/linux/zte/patches-7.3"
P210 = PATCHES / "210-soc-zx279133-boot-slots.patch"
P211 = PATCHES / "211-soc-zx279133-dynamic-ram-secmon.patch"
P212 = PATCHES / "212-soc-zx279133-g100-dynamic-panel-vid.patch"


def extract_panel_c() -> str:
    """Apply patch 212 in a fresh temp tree on top of the post-211 Makefile and return the C source."""
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        makefile = t / "drivers/soc/zte/Makefile"
        makefile.parent.mkdir(parents=True)
        makefile.write_text(
            "# SPDX-License-Identifier: GPL-2.0-only\n"
            "\n"
            "obj-$(CONFIG_ZTE_ZX279133_BOOTINFO) += zx279133-bootinfo.o\n"
            "obj-$(CONFIG_ZTE_ZX279133_ROOTFS) += zx279133-rootfs.o\n"
            "obj-$(CONFIG_OF_RESERVED_MEM) += zx279133-secmon.o\n"
        )
        res = subprocess.run(
            ["patch", "-d", str(t), "-p1", "--fuzz=0", "--no-backup-if-mismatch"],
            input=P212.read_bytes(),
            capture_output=True,
        )
        if res.returncode != 0:
            raise AssertionError(
                f"patch -F0 failed:\nSTDOUT: {res.stdout.decode()}\nSTDERR: {res.stderr.decode()}"
            )
        mf = makefile.read_text()
        if "obj-$(CONFIG_ZTE_ZX279133_BOOTINFO) += zx279133-g100-panel.o" not in mf:
            raise AssertionError(f"Makefile missing zx279133-g100-panel.o:\n{mf}")
        return (t / "drivers/soc/zte/zx279133-g100-panel.c").read_text()


HARNESS_PREFIX = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint32_t __be32;

#define U32_MAX ((u32)~0U)
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define GFP_KERNEL 0
#define __init
#define arch_initcall(fn) static int (*test_init_fn)(void) = (fn)
#define pr_info(...) do { } while (0)
#define pr_warn(...) do { } while (0)

static inline __be32 cpu_to_be32(u32 v) {
    return ((v & 0x000000ffU) << 24) |
           ((v & 0x0000ff00U) << 8)  |
           ((v & 0x00ff0000U) >> 8)  |
           ((v & 0xff000000U) >> 24);
}
static inline u32 be32_to_cpu(__be32 v) { return cpu_to_be32(v); }

static void *kzalloc(size_t sz, int gfp) { (void)gfp; return calloc(1, sz); }
static char *kstrdup(const char *s, int gfp) { (void)gfp; return strdup(s); }
static void *kmemdup(const void *src, size_t len, int gfp) {
    (void)gfp;
    void *p = malloc(len);
    if (p) memcpy(p, src, len);
    return p;
}
static void kfree(const void *p) { free((void *)p); }

struct property {
    char *name;
    int length;
    void *value;
    struct property *next;
};

struct device_node {
    const char *path;
    const char *compatible;
    struct property *properties;
    struct property *deadprops;
    struct device_node *children;
    struct device_node *sibling;
    struct device_node *gpio_ctrl;
    u32 gpio_pin;
    u32 gpio_flags;
    bool has_gpio;
    int refcount;
};

struct of_phandle_args {
    struct device_node *np;
    int args_count;
    u32 args[4];
};

static struct device_node *g_all_nodes[32];
static size_t g_num_nodes;
static const char *g_machine_compat[4];
static int g_update_calls;
static int g_add_calls;
static int g_remove_calls;

static void mock_reset_tree(void) {
    g_num_nodes = 0;
    memset(g_all_nodes, 0, sizeof(g_all_nodes));
    memset(g_machine_compat, 0, sizeof(g_machine_compat));
    g_update_calls = 0;
    g_add_calls = 0;
    g_remove_calls = 0;
}

static struct device_node *mock_node(const char *path, const char *compat) {
    struct device_node *n = calloc(1, sizeof(*n));
    n->path = path;
    n->compatible = compat;
    g_all_nodes[g_num_nodes++] = n;
    return n;
}

static void mock_add_child(struct device_node *parent, struct device_node *child) {
    struct device_node **pp = &parent->children;
    while (*pp) pp = &(*pp)->sibling;
    *pp = child;
}

static void mock_prop_raw(struct device_node *np, const char *name, const void *val, int len) {
    struct property *p = calloc(1, sizeof(*p));
    p->name = strdup(name);
    p->length = len;
    if (len > 0 && val) {
        p->value = malloc((size_t)len);
        memcpy(p->value, val, (size_t)len);
    }
    p->next = np->properties;
    np->properties = p;
}

static void mock_prop_str(struct device_node *np, const char *name, const char *s) {
    mock_prop_raw(np, name, s, (int)(strlen(s) + 1));
}

static void mock_prop_u32(struct device_node *np, const char *name, u32 v) {
    __be32 be = cpu_to_be32(v);
    mock_prop_raw(np, name, &be, (int)sizeof(be));
}

static void mock_prop_bool(struct device_node *np, const char *name) {
    mock_prop_raw(np, name, NULL, 0);
}

static struct device_node *of_node_get(struct device_node *np) {
    if (np) np->refcount++;
    return np;
}

static void of_node_put(struct device_node *np) {
    if (np) {
        assert(np->refcount > 0);
        np->refcount--;
    }
}

static bool of_machine_is_compatible(const char *compat) {
    for (size_t i = 0; i < ARRAY_SIZE(g_machine_compat); i++) {
        if (g_machine_compat[i] && strcmp(g_machine_compat[i], compat) == 0)
            return true;
    }
    return false;
}

static struct device_node *of_find_node_by_path(const char *path) {
    for (size_t i = 0; i < g_num_nodes; i++) {
        if (g_all_nodes[i]->path && strcmp(g_all_nodes[i]->path, path) == 0)
            return of_node_get(g_all_nodes[i]);
    }
    return NULL;
}

static struct device_node *of_find_compatible_node(struct device_node *from,
                                                   const char *type,
                                                   const char *compat) {
    size_t start = 0;
    (void)type;
    if (from) {
        for (size_t i = 0; i < g_num_nodes; i++) {
            if (g_all_nodes[i] == from) {
                start = i + 1;
                break;
            }
        }
        of_node_put(from);
    }
    for (size_t i = start; i < g_num_nodes; i++) {
        if (g_all_nodes[i]->compatible &&
            strcmp(g_all_nodes[i]->compatible, compat) == 0)
            return of_node_get(g_all_nodes[i]);
    }
    return NULL;
}

#define for_each_compatible_node(dn, type, compatible) \
    for (dn = of_find_compatible_node(NULL, type, compatible); dn; \
         dn = of_find_compatible_node(dn, type, compatible))

static struct device_node *of_get_next_child(const struct device_node *np,
                                             struct device_node *prev) {
    struct device_node *next = prev ? prev->sibling : (np ? np->children : NULL);
    of_node_put(prev);
    return of_node_get(next);
}

#define for_each_child_of_node(parent, child) \
    for (child = of_get_next_child(parent, NULL); child != NULL; \
         child = of_get_next_child(parent, child))

static struct property *of_find_property(const struct device_node *np,
                                         const char *name, int *lenp) {
    for (struct property *p = np ? np->properties : NULL; p; p = p->next) {
        if (strcmp(p->name, name) == 0) {
            if (lenp) *lenp = p->length;
            return p;
        }
    }
    return NULL;
}

static int of_property_read_string(const struct device_node *np,
                                   const char *name, const char **out) {
    struct property *p = of_find_property(np, name, NULL);
    if (!p || !p->value) return -EINVAL;
    *out = (const char *)p->value;
    return 0;
}

static int of_property_read_u32(const struct device_node *np,
                                const char *name, u32 *out) {
    struct property *p = of_find_property(np, name, NULL);
    if (!p || !p->value || p->length < 4) return -EINVAL;
    __be32 be;
    memcpy(&be, p->value, sizeof(be));
    *out = be32_to_cpu(be);
    return 0;
}

static int of_add_property(struct device_node *np, struct property *prop) {
    if (of_find_property(np, prop->name, NULL)) return -EEXIST;
    prop->next = np->properties;
    np->properties = prop;
    g_add_calls++;
    return 0;
}

static int of_remove_property(struct device_node *np, struct property *prop) {
    for (struct property **pp = &np->properties; *pp; pp = &(*pp)->next) {
        if (*pp == prop) {
            *pp = prop->next;
            prop->next = np->deadprops;
            np->deadprops = prop;
            g_remove_calls++;
            return 0;
        }
    }
    return -ENODEV;
}

static int of_update_property(struct device_node *np, struct property *newprop) {
    for (struct property **pp = &np->properties; *pp; pp = &(*pp)->next) {
        if (strcmp((*pp)->name, newprop->name) == 0) {
            struct property *old = *pp;
            newprop->next = old->next;
            *pp = newprop;
            old->next = np->deadprops;
            np->deadprops = old;
            g_update_calls++;
            return 0;
        }
    }
    newprop->next = np->properties;
    np->properties = newprop;
    g_update_calls++;
    return 0;
}

static int of_parse_phandle_with_args(const struct device_node *np,
                                      const char *list_name,
                                      const char *cells_name,
                                      int index,
                                      struct of_phandle_args *out_args) {
    (void)list_name;
    (void)cells_name;
    if (index != 0 || !np || !np->has_gpio) return -ENOENT;
    out_args->np = of_node_get(np->gpio_ctrl);
    out_args->args_count = 2;
    out_args->args[0] = np->gpio_pin;
    out_args->args[1] = np->gpio_flags;
    return 0;
}
"""

HARNESS_MAIN = r"""
struct mock_board {
    struct device_node *root;
    struct device_node *chosen;
    struct device_node *ports[4];
    struct device_node *led1;
    struct device_node *leds[3];
    struct device_node *led_other_exp;
};

static struct mock_board build_unified_17n3_tree(const char *compat0,
                                                 const char *bootargs,
                                                 bool with_marker) {
    struct mock_board b = {0};
    mock_reset_tree();
    g_machine_compat[0] = compat0;
    g_machine_compat[1] = "zte,zx279133";

    b.root = mock_node("/", compat0);
    mock_prop_str(b.root, "compatible", compat0);
    if (with_marker)
        mock_prop_bool(b.root, "zte,lan-panel-v1");

    b.chosen = mock_node("/chosen", NULL);
    if (bootargs)
        mock_prop_str(b.chosen, "bootargs", bootargs);

    struct device_node *ge = mock_node("/soc/ethernet@19000000/ge-ports",
                                       "zte,zx279133-direct-ge-ports");
    static const char *init_ge[4] = { "lan2", "lan3", "lan4", "lan5" };
    for (u32 i = 0; i < 4; i++) {
        b.ports[i] = mock_node(NULL, NULL);
        mock_prop_u32(b.ports[i], "reg", i);
        mock_prop_str(b.ports[i], "label", init_ge[i]);
        mock_add_child(ge, b.ports[i]);
    }

    /* Put disabled pca9535@22 BEFORE enabled pca9535@21 to prove addr==0x21 filtering! */
    struct device_node *pca22 = mock_node("/i2c-pca9535/gpio@22", "nxp,pca9535");
    mock_prop_u32(pca22, "reg", 0x22);
    struct device_node *pca21 = mock_node("/i2c-pca9535/gpio@21", "nxp,pca9535");
    mock_prop_u32(pca21, "reg", 0x21);

    struct device_node *gpio_leds = mock_node("/gpio-leds", "gpio-leds");

    b.led1 = mock_node(NULL, NULL);
    mock_prop_str(b.led1, "label", "green:lan1");
    mock_prop_u32(b.led1, "function-enumerator", 1);
    b.led1->has_gpio = true;
    b.led1->gpio_ctrl = pca21;
    b.led1->gpio_pin = 10;
    b.led1->gpio_flags = 1;
    mock_add_child(gpio_leds, b.led1);

    static const char *init_led[3] = { "green:lan2", "green:lan3", "green:lan4" };
    static const u32 init_enum[3] = { 2, 3, 4 };
    for (u32 i = 0; i < 3; i++) {
        b.leds[i] = mock_node(NULL, NULL);
        mock_prop_str(b.leds[i], "label", init_led[i]);
        mock_prop_u32(b.leds[i], "function-enumerator", init_enum[i]);
        b.leds[i]->has_gpio = true;
        b.leds[i]->gpio_ctrl = pca21;
        b.leds[i]->gpio_pin = 12 + i;
        b.leds[i]->gpio_flags = 1;
        mock_add_child(gpio_leds, b.leds[i]);
    }

    /* LED on pca9535@22 pin 12 MUST NEVER be touched */
    b.led_other_exp = mock_node(NULL, NULL);
    mock_prop_str(b.led_other_exp, "label", "green:aux");
    mock_prop_u32(b.led_other_exp, "function-enumerator", 9);
    b.led_other_exp->has_gpio = true;
    b.led_other_exp->gpio_ctrl = pca22;
    b.led_other_exp->gpio_pin = 12;
    b.led_other_exp->gpio_flags = 1;
    mock_add_child(gpio_leds, b.led_other_exp);

    return b;
}

static void assert_zero_refleaks(void) {
    for (size_t i = 0; i < g_num_nodes; i++) {
        assert(g_all_nodes[i]->refcount == 0);
    }
}

static const char *get_str(struct device_node *np, const char *name) {
    const char *s = NULL;
    assert(of_property_read_string(np, name, &s) == 0);
    return s;
}

static u32 get_u32(struct device_node *np, const char *name) {
    u32 v = 0;
    assert(of_property_read_u32(np, name, &v) == 0);
    return v;
}

int main(void) {
    /* 1. Strict vid= parser tests */
    u32 vid = 999;
    assert(zx279133_parse_bootargs_vid("console=ttyS0,115200 vid=14 patch=9ff70000", &vid) && vid == 14);
    assert(zx279133_parse_bootargs_vid("root=/dev/mtdblock8;vid=10;mem=512M", &vid) && vid == 10);
    assert(zx279133_parse_bootargs_vid("vid=14 vid=10", &vid) && vid == 10);
    assert(zx279133_parse_bootargs_vid("vid=10 vid=bad", &vid) && vid == 10);
    assert(!zx279133_parse_bootargs_vid("myvid=10 xvid=14", &vid));
    assert(!zx279133_parse_bootargs_vid("vid=10x vid= vid=-1 vid=999999999999", &vid));
    assert(!zx279133_parse_bootargs_vid("", &vid));
    assert(!zx279133_parse_bootargs_vid(NULL, &vid));

    /* 2. Unified zte,g100s-17n3 booted on G100P-17N3 (vid=10) */
    {
        struct mock_board b = build_unified_17n3_tree(
            "zte,g100s-17n3",
            "console=ttyS0,115200 vid=10 patch=9ff70000",
            true
        );
        assert(test_init_fn() == 0);
        assert_zero_refleaks();
        /* /compatible MUST stay untouched for unified OTA/sysupgrade! */
        assert(strcmp(get_str(b.root, "compatible"), "zte,g100s-17n3") == 0);
        /* /zte,lan-panel-v1 MUST be removed */
        assert(of_find_property(b.root, "zte,lan-panel-v1", NULL) == NULL);
        assert(g_remove_calls == 1);
        /* port@0..3 = lan5, lan2, lan3, lan4 */
        assert(strcmp(get_str(b.ports[0], "label"), "lan5") == 0);
        assert(strcmp(get_str(b.ports[1], "label"), "lan2") == 0);
        assert(strcmp(get_str(b.ports[2], "label"), "lan3") == 0);
        assert(strcmp(get_str(b.ports[3], "label"), "lan4") == 0);
        /* pca9535@21 pins 12/13/14 = green:lan5/2/3 (enums 5/2/3) */
        assert(strcmp(get_str(b.leds[0], "label"), "green:lan5") == 0);
        assert(get_u32(b.leds[0], "function-enumerator") == 5);
        assert(strcmp(get_str(b.leds[1], "label"), "green:lan2") == 0);
        assert(get_u32(b.leds[1], "function-enumerator") == 2);
        assert(strcmp(get_str(b.leds[2], "label"), "green:lan3") == 0);
        assert(get_u32(b.leds[2], "function-enumerator") == 3);
        /* pin 10 (lan1) and pca9535@22 pin 12 untouched */
        assert(strcmp(get_str(b.led1, "label"), "green:lan1") == 0);
        assert(get_u32(b.led1, "function-enumerator") == 1);
        assert(strcmp(get_str(b.led_other_exp, "label"), "green:aux") == 0);
        assert(get_u32(b.led_other_exp, "function-enumerator") == 9);
    }

    /* 3. Unified zte,g100s-17n3 booted on G100S-17N3 (vid=14): idempotent zero-mutation */
    {
        struct mock_board b = build_unified_17n3_tree(
            "zte,g100s-17n3",
            "console=ttyS0,115200 vid=14 patch=9ff70000",
            true
        );
        assert(test_init_fn() == 0);
        assert_zero_refleaks();
        assert(g_update_calls == 0 && g_add_calls == 0 && g_remove_calls == 0);
        assert(of_find_property(b.root, "zte,lan-panel-v1", NULL) != NULL);
        assert(strcmp(get_str(b.ports[0], "label"), "lan2") == 0);
        assert(strcmp(get_str(b.ports[3], "label"), "lan5") == 0);
        assert(strcmp(get_str(b.leds[2], "label"), "green:lan4") == 0);
        assert(get_u32(b.leds[2], "function-enumerator") == 4);
    }

    /* 4. Absent or unknown vid= preserves static DTB defaults */
    {
        struct mock_board b = build_unified_17n3_tree(
            "zte,g100s-17n3",
            "console=ttyS0,115200 patch=9ff70000",
            true
        );
        assert(test_init_fn() == 0);
        assert_zero_refleaks();
        assert(g_update_calls == 0 && g_add_calls == 0 && g_remove_calls == 0);
        assert(of_find_property(b.root, "zte,lan-panel-v1", NULL) != NULL);
    }

    /* 5. Non-17N3 boards (e.g. G100P-17N6) are never mutated */
    {
        struct mock_board b = build_unified_17n3_tree(
            "zte,g100p-17n6",
            "console=ttyS0,115200 vid=10",
            true
        );
        assert(test_init_fn() == 0);
        assert_zero_refleaks();
        assert(g_update_calls == 0 && g_add_calls == 0 && g_remove_calls == 0);
        assert(of_find_property(b.root, "zte,lan-panel-v1", NULL) != NULL);
        assert(strcmp(get_str(b.ports[0], "label"), "lan2") == 0);
    }

    puts("G100_DYNAMIC_PANEL_VID_C_TESTS_OK");
    return 0;
}
"""


class G100DynamicPanelVidTests(unittest.TestCase):
    def test_patch_212_format_and_strict_fuzz0_replay(self):
        text = P212.read_text()
        # No trailing whitespace on added lines
        for lineno, line in enumerate(text.splitlines(), 1):
            if line.startswith("+") and not line.startswith("+++"):
                self.assertEqual(
                    line, line.rstrip(" \t"),
                    f"{P212.name}:{lineno} has trailing whitespace",
                )
        c_src = extract_panel_c()
        self.assertIn("arch_initcall(zx279133_g100_panel_init);", c_src)
        self.assertIn("of_update_property", c_src)
        self.assertIn("of_remove_property", c_src)

    def test_c_runtime_vid10_vid14_and_refcount_safety(self):
        c_src = extract_panel_c()
        stripped = re.sub(r"^\s*#include\s*<linux/[^>]+>\s*$", "", c_src, flags=re.M)
        full_src = HARNESS_PREFIX + "\n" + stripped + "\n" + HARNESS_MAIN
        with tempfile.TemporaryDirectory() as tmp:
            src_path = Path(tmp) / "test_panel.c"
            bin_path = Path(tmp) / "test_panel"
            src_path.write_text(full_src)
            cc = subprocess.run(
                ["cc", "-O2", "-Wall", "-Wextra", "-Werror", str(src_path), "-o", str(bin_path)],
                capture_output=True, text=True,
            )
            self.assertEqual(cc.returncode, 0, f"host C compile failed:\n{cc.stderr}")
            run = subprocess.run([str(bin_path)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, f"host C test failed:\n{run.stdout}\n{run.stderr}")
            self.assertIn("G100_DYNAMIC_PANEL_VID_C_TESTS_OK", run.stdout)

    def test_lima_aarch64_kbuild_compile_zero_warnings(self):
        if not shutil.which("limactl"):
            self.skipTest("limactl not installed")
        try:
            b = lima_build()
        except RuntimeError as e:
            self.skipTest(str(e))
        c_src = extract_panel_c()
        script = f"""
set -euo pipefail
K={b.kernel!r}
export STAGING_DIR={b.staging!r}
T=$(mktemp -d /tmp/test-212-kbuild.XXXXXX)
trap 'rm -rf "$T"' EXIT
cat > "$T/zx279133-g100-panel.c"
FLAGS=$(python3 -c '
import re, pathlib
s = pathlib.Path("{b.kernel}/drivers/soc/zte/.zx279133-bootinfo.o.cmd").read_text()
m = re.search(r"savedcmd_drivers/soc/zte/zx279133-bootinfo\\.o\\s*:=\\s*(.*)", s)
toks = m.group(1).split()
out = []
skip = False
for t in toks[1:]:
    if skip:
        skip = False
        continue
    if t in ("-c", "-o", "-MD", "-MF", "-MT"):
        if t in ("-o", "-MF", "-MT"):
            skip = True
        continue
    if t.startswith("-Wp,-MMD,") or t.endswith(".c") or t.endswith(".o") or t.startswith("drivers/soc/zte/"):
        continue
    out.append(t)
print(" ".join(out))
')
cd "$K"
{b.gcc!r} $FLAGS -Wall -Werror -c "$T/zx279133-g100-panel.c" -o "$T/zx279133-g100-panel.o"
test -s "$T/zx279133-g100-panel.o"
"""
        res = subprocess.run(
            ["limactl", "shell", LIMA_VM, "--", "bash", "-c", script],
            input=c_src.encode(),
            capture_output=True,
        )
        self.assertEqual(
            res.returncode, 0,
            f"Lima aarch64 compile failed:\nSTDOUT: {res.stdout.decode()}\nSTDERR: {res.stderr.decode()}",
        )


if __name__ == "__main__":
    unittest.main()
