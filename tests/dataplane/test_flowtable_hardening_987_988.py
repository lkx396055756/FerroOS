# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic C, replay, and Lima aarch64 compile tests for patches 987, 988 (and 777 compile)."""
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

if __package__:
    from .lima_kbuild import LIMA_VM, lima_build
else:
    from lima_kbuild import LIMA_VM, lima_build

ROOT = Path(__file__).resolve().parents[2]
GENERIC_PATCH_DIRS = [
    ROOT / "target/linux/generic/backport-7.3",
    ROOT / "target/linux/generic/pending-7.3",
    ROOT / "target/linux/generic/hack-7.3",
]
ZTE_PATCHES = ROOT / "target/linux/zte/patches-7.3"
PATCH_777 = ZTE_PATCHES / "777-net-zx279133-woe-ring-safety.patch"
PATCH_987 = ZTE_PATCHES / "987-netfilter-flowtable-backoff-and-stats-fix.patch"
PATCH_988 = ZTE_PATCHES / "988-net-zx279133-ctrl-udp-exclude.patch"


def _extract_func(src: str, sig_prefix: str) -> str:
    idx = src.index(sig_prefix)
    start = src.rindex("\n", 0, idx) + 1 if "\n" in src[:idx] else 0
    brace = src.index("{", idx)
    depth = 0
    in_str = None
    in_line_comment = False
    in_block_comment = False
    i = brace
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
        elif in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 1
        elif in_str:
            if ch == "\\":
                i += 1
            elif ch == in_str:
                in_str = None
        else:
            if ch == "/" and nxt == "/":
                in_line_comment = True
                i += 1
            elif ch == "/" and nxt == "*":
                in_block_comment = True
                i += 1
            elif ch in ('"', "'"):
                in_str = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return src[start:i + 1] + "\n"
        i += 1
    raise AssertionError(f"Unclosed brace for {sig_prefix}")


def _check_symmetric_3_3_context(patch_text: str, name: str):
    lines = patch_text.splitlines()
    i = 0
    hunks = 0
    while i < len(lines):
        m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", lines[i])
        if not m:
            i += 1
            continue
        hunks += 1
        old_start = int(m.group(1))
        i += 1
        hunk_lines = []
        while i < len(lines) and not lines[i].startswith(("@@ ", "--- ", "+++ ")):
            if lines[i].startswith((" ", "+", "-")):
                hunk_lines.append(lines[i])
            i += 1
        lead = 0
        for hl in hunk_lines:
            if hl.startswith(" "):
                lead += 1
            else:
                break
        trail = 0
        for hl in reversed(hunk_lines):
            if hl.startswith(" "):
                trail += 1
            else:
                break
        if old_start > 1:
            assert lead == 3, f"{name} hunk #{hunks} at line {old_start} has {lead} leading context (expected 3)"
        assert trail == 3, f"{name} hunk #{hunks} at line {old_start} has {trail} trailing context (expected 3)"
    assert hunks > 0, f"{name} has no hunks"


def _replay_offline_offload_c(work: Path) -> str:
    rel = "drivers/net/ethernet/zte/zx279133-offload.c"
    (work / rel).parent.mkdir(parents=True, exist_ok=True)
    wanted = rel.encode()
    for p in sorted(ZTE_PATCHES.glob("*.patch")):
        blocks = re.split(rb"(?m)(?=^--- (?:a/|/dev/null))", p.read_bytes())
        chunks = []
        for b in blocks:
            m = re.match(rb"--- [^\n]+\n\+\+\+ b/([^\s\t\r\n]+)", b)
            if m and m.group(1) == wanted:
                chunks.append(b)
        if not chunks:
            continue
        payload = b"".join(chunks)
        if p.name == PATCH_988.name:
            dry = subprocess.run(
                ["patch", "--dry-run", "-p1", "-f", "-F0", "--verbose"],
                cwd=work, input=payload, capture_output=True, timeout=30,
            )
            out = (dry.stdout + dry.stderr).decode(errors="replace")
            if dry.returncode or re.search(r"offset|fuzz", out, re.I):
                raise AssertionError(f"{p.name} dry-run failed:\n{out}")
        res = subprocess.run(
            ["patch", "-p1", "-f", "-F0", "-s"],
            cwd=work, input=payload, capture_output=True, timeout=30,
        )
        if res.returncode:
            raise AssertionError(
                f"{p.name} apply failed:\n"
                f"{res.stdout.decode(errors='replace')}\n"
                f"{res.stderr.decode(errors='replace')}"
            )
    return (work / rel).read_text()


class FlowtableHardening987And988Tests(unittest.TestCase):
    COMPILE_TARGETS = [
        ("drivers/net/ethernet/zte/zx279133-idm.c", "zx279133_eth"),
        ("drivers/net/ethernet/zte/zx279133-woe.c", "zx279133_eth"),
        ("drivers/net/ethernet/zte/zx279133-wifi.c", "zx279133_eth"),
        ("drivers/net/ethernet/zte/zx279133-offload.c", "zx279133_fnoffload"),
        ("net/netfilter/nf_flow_table_core.c", "nf_flow_table"),
        ("net/netfilter/nf_flow_table_offload.c", "nf_flow_table"),
    ]

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="ft-987-988-")
        cls.work = Path(cls._tmp.name)
        cls.offload_c_offline = _replay_offline_offload_c(cls.work / "offline")
        cls.kwork = None
        cls.build = None
        if shutil.which("limactl"):
            cls.build = lima_build()
            cls.kwork = cls.work / "ksrc"
            cls.kwork.mkdir(parents=True)
            cls._replay_full_kernel_targets(cls.kwork, cls.build)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    @classmethod
    def _replay_full_kernel_targets(cls, work: Path, build):
        patch_dirs = GENERIC_PATCH_DIRS + [ZTE_PATCHES]
        all_targets = {
            "include/linux/netdevice.h",
            "include/net/netfilter/nf_flow_table.h",
            "include/net/netns/flow_table.h",
            "include/net/flow_offload.h",
            *(rel for rel, _ in cls.COMPILE_TARGETS),
        }
        for d in patch_dirs:
            if not d.is_dir():
                continue
            for p in sorted(d.glob("*.patch")):
                for m in re.finditer(
                    rb"^\+\+\+ b/((?:drivers/net/ethernet/zte|include)/[^\t\n]+\.h)\b",
                    p.read_bytes(), re.M,
                ):
                    all_targets.add(m.group(1).decode())

        for fdir in (ROOT / "target/linux/zte/files", ROOT / "target/linux/zte/files-7.3"):
            if fdir.is_dir():
                for sub in ("drivers/net/ethernet/zte", "include"):
                    src_sub = fdir / sub
                    if src_sub.is_dir():
                        shutil.copytree(src_sub, work / sub, dirs_exist_ok=True)
                        for fp in (work / sub).rglob("*"):
                            if fp.is_file():
                                all_targets.add(str(fp.relative_to(work)))

        fetch_py = (
            "import io, sys, tarfile\n"
            f"targets = {sorted(all_targets)!r}\n"
            f'prefix = "linux-{build.version}/"\n'
            'want = {prefix + t: t for t in targets}\n'
            "out = io.BytesIO()\n"
            f'with tarfile.open({build.tarball!r}, "r:xz") as src, tarfile.open(fileobj=out, mode="w") as dst:\n'
            "    for m in src:\n"
            "        if m.name in want:\n"
            "            data = src.extractfile(m).read()\n"
            "            info = tarfile.TarInfo(want[m.name])\n"
            "            info.size = len(data)\n"
            "            dst.addfile(info, io.BytesIO(data))\n"
            "sys.stdout.buffer.write(out.getvalue())\n"
        )
        r = subprocess.run(["limactl", "shell", LIMA_VM, "python3", "-c", fetch_py],
                           capture_output=True, check=False)
        if r.returncode != 0:
            raise AssertionError(r.stderr.decode(errors="replace"))
        subprocess.run(["tar", "-xf", "-"], cwd=work, input=r.stdout, check=True)

        strict_names = {PATCH_777.name, PATCH_987.name, PATCH_988.name}
        for d in patch_dirs:
            if not d.is_dir():
                continue
            for p in sorted(d.glob("*.patch")):
                blocks = re.split(rb"(?m)(?=^--- (?:a/|/dev/null))", p.read_bytes())
                selected = []
                for blk in blocks:
                    m = re.search(rb"^\+\+\+ b/([^\t\n]+)", blk, re.M)
                    if m and m.group(1).decode() in all_targets:
                        (work / m.group(1).decode()).parent.mkdir(parents=True, exist_ok=True)
                        selected.append(blk)
                if not selected:
                    continue
                payload = b"".join(selected)
                if p.name in strict_names:
                    dry = subprocess.run(
                        ["patch", "--dry-run", "-p1", "-f", "-F0", "--verbose"],
                        cwd=work, input=payload, capture_output=True, check=False,
                    )
                    out = (dry.stdout + dry.stderr).decode(errors="replace")
                    if dry.returncode != 0 or re.search(r"offset|fuzz", out, re.I):
                        raise AssertionError(f"{p.name} strict -F0 dry-run failed:\n{out}")
                pr = subprocess.run(
                    ["patch", "-p1", "-f", "-F0"], cwd=work, input=payload,
                    capture_output=True, check=False,
                )
                if pr.returncode != 0:
                    raise AssertionError(
                        f"-F0 apply failed: {p.name}:\n"
                        f"{pr.stdout.decode(errors='replace')}\n{pr.stderr.decode(errors='replace')}"
                    )

    def _compile_and_run(self, c_src: str, tag: str):
        cc = os.environ.get("CC") or shutil.which("clang") or shutil.which("cc")
        if not cc:
            self.skipTest("requires host C compiler")
        exe = self.work / f"test_{tag}"
        res = subprocess.run(
            [cc, "-std=gnu11", "-Wall", "-Werror", "-O2", "-x", "c", "-", "-o", str(exe)],
            input=c_src, text=True, capture_output=True,
        )
        self.assertEqual(res.returncode, 0, f"C compile failed for {tag}:\n{res.stderr}")
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, f"C test failed for {tag}:\n{run.stdout}\n{run.stderr}")

    def test_patches_987_988_format_whitespace_and_pppoe_hard_guard(self):
        for p in (PATCH_987, PATCH_988):
            raw = p.read_text()
            _check_symmetric_3_3_context(raw, p.name)
            for lineno, line in enumerate(raw.splitlines(), 1):
                if line.startswith("+") and not line.startswith("+++"):
                    self.assertEqual(line, line.rstrip(" \t"), f"{p.name}:{lineno} trailing ws")
            # HARD GUARD: NEVER import FLOW_DISSECTOR_KEY_PPPOE!
            self.assertNotIn("FLOW_DISSECTOR_KEY_PPPOE", raw)

        # Verify 380 supported_keys / used_keys and 986 PON ingress VLAN rewrite are untouched
        parse = _extract_func(self.offload_c_offline, "\nzx279133_flow_parse(")
        self.assertNotIn("FLOW_DISSECTOR_KEY_PPPOE", parse)
        self.assertIn("rule->match.dissector->used_keys & ~supported_keys", parse)
        self.assertIn("FLOW_ACTION_PPPOE_PUSH", parse)
        self.assertIn("ETH_P_PPP_SES", parse)
        self.assertEqual(parse.count("zte_nppt_dev_in_vlan_port_pon_vid("), 2)

        if self.kwork:
            ft_off = (self.kwork / "net/netfilter/nf_flow_table_offload.c").read_text()
            ft_h = (self.kwork / "include/net/netfilter/nf_flow_table.h").read_text()
            self.assertNotIn("FLOW_DISSECTOR_KEY_PPPOE", ft_off)
            self.assertIn("atomic_t\t\t\thw_sync_pending;", ft_h)
            self.assertNotIn("hw_resync_pending", ft_h)
            self.assertIn("NF_FLOW_WANT_STATS", ft_h)
            self.assertIn("nf_flow_offload_stats_wq  = alloc_workqueue(\"nf_ft_offload_stats\",\n"
                          "\t\t\t\t\t\t    WQ_UNBOUND | WQ_SYSFS, 1);", ft_off)

    def test_c_988_ctrl_udp_9_port_exclusion_and_3478_pppoe_preserved(self):
        ctrl_fn = _extract_func(self.offload_c_offline, "static bool zx279133_flow_ctrl_udp_port(")
        parse_fn = _extract_func(self.offload_c_offline, "\nzx279133_flow_parse(")
        # Since Patch 991 the kernel-side filter delegates to the ferro-npu-kcore
        # ABI (`ferro_npu_flow_is_ctrl_udp_port`); the authoritative 9-port list
        # lives in Rust. Parse it and generate the C stub so the snippet stays
        # self-contained while pinning the Rust list to exactly those 9 ports.
        key_rs = (
            ROOT / "package/zte/ferro-kcore/crates/ferro-npu-kcore/src/flow/key.rs"
        ).read_text()
        m = re.search(
            r"pub const fn is_ctrl_udp_port\(port: u16\) -> bool \{\s*"
            r"matches!\(port,\s*([0-9]+(?:\s*\|\s*[0-9]+)*)\s*\)",
            key_rs,
        )
        self.assertIsNotNone(m, "ferro-npu-kcore flow::key::is_ctrl_udp_port not found")
        rust_ports = sorted(int(x) for x in re.split(r"\s*\|\s*", m.group(1)))
        self.assertEqual(rust_ports, [53, 67, 68, 123, 546, 547, 1900, 5060, 5353])
        ports_arr = ", ".join(str(p) for p in rust_ports)
        # Verify the exact call site in zx279133_flow_parse uses *ip_proto == IPPROTO_UDP + ntohs()
        self.assertIn(
            "if (*ip_proto == IPPROTO_UDP &&\n"
            "\t    (zx279133_flow_ctrl_udp_port(ntohs(ports.key->src)) ||\n"
            "\t     zx279133_flow_ctrl_udp_port(ntohs(ports.key->dst)))) {",
            parse_fn,
        )
        c_src = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint16_t __be16;
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
static inline __be16 htons(u16 x) { return __builtin_bswap16(x); }
static inline u16 ntohs(__be16 x) { return __builtin_bswap16(x); }

static const u16 FERRO_CTRL_UDP_PORTS[] = { """ + ports_arr + r""" };

/* Mirrors ferro-npu-kcore flow::key::is_ctrl_udp_port via the kcore ABI. */
static uint8_t ferro_npu_flow_is_ctrl_udp_port(u16 sport, u16 dport) {
    for (unsigned i = 0; i < sizeof(FERRO_CTRL_UDP_PORTS) / sizeof(FERRO_CTRL_UDP_PORTS[0]); i++) {
        if (FERRO_CTRL_UDP_PORTS[i] == sport || FERRO_CTRL_UDP_PORTS[i] == dport)
            return 1;
    }
    return 0;
}

""" + ctrl_fn + r"""

static bool would_exclude(u8 proto, u16 sport_host, u16 dport_host) {
    __be16 sport = htons(sport_host);
    __be16 dport = htons(dport_host);
    return proto == IPPROTO_UDP &&
           (zx279133_flow_ctrl_udp_port(ntohs(sport)) ||
            zx279133_flow_ctrl_udp_port(ntohs(dport)));
}

int main(void) {
    const u16 excluded[9] = { 53, 67, 68, 123, 546, 547, 1900, 5060, 5353 };
    for (int i = 0; i < 9; i++) {
        u16 p = excluded[i];
        /* Rejected on both sport and dport for UDP */
        assert(would_exclude(IPPROTO_UDP, p, 40000));
        assert(would_exclude(IPPROTO_UDP, 40000, p));
        assert(would_exclude(IPPROTO_UDP, p, p));
        /* TCP on the same port must NOT be excluded by the UDP control filter */
        assert(!would_exclude(IPPROTO_TCP, p, 40000));
        assert(!would_exclude(IPPROTO_TCP, 40000, p));
    }

    /* 3478 (STUN/WebRTC) and normal UDP ports MUST be preserved */
    const u16 allowed[] = {
        3478, 3479, 443, 80, 51820, 4500, 500,
        52, 54, 66, 69, 122, 124, 545, 548, 1899, 1901, 5059, 5061, 5352, 5354,
        0, 65535
    };
    for (unsigned i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
        assert(!would_exclude(IPPROTO_UDP, allowed[i], 50000));
        assert(!would_exclude(IPPROTO_UDP, 50000, allowed[i]));
    }

    /* Exhaustive check across all 65536 UDP ports: strictly those 9 match */
    int total = 0;
    for (int p = 0; p < 65536; p++) {
        if (zx279133_flow_ctrl_udp_port((u16)p))
            total++;
    }
    assert(total == 9);
    return 0;
}
"""
        self._compile_and_run(c_src, "ctrl_udp_988")

    def test_c_987_tiered_backoff_expedite_retry_and_adaptive_shards(self):
        if not self.kwork:
            self.skipTest("requires Lima kernel source replay")
        ft_off = (self.kwork / "net/netfilter/nf_flow_table_offload.c").read_text()
        calc_fn = _extract_func(ft_off, "static unsigned int nf_flow_offload_calc_shards(")
        delay_fn = _extract_func(ft_off, "static u32 nf_flow_hw_retry_delay(")
        record_fn = _extract_func(ft_off, "static void nf_flow_hw_record(")
        exp_fn = _extract_func(ft_off, "void nf_flow_offload_expedite_retry(")
        c_src = r"""
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int32_t s32;
typedef int spinlock_t;

#define HZ 250U
#define U32_MAX UINT32_MAX
#define BIT(n) (1U << (n))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define max_t(t, a, b) ((t)(a) > (t)(b) ? (t)(a) : (t)(b))
#define msecs_to_jiffies(ms) (((ms) * HZ + 999U) / 1000U)
#define NF_FLOW_HW_RETRY_MAX_SHIFT 5U
#define NF_FLOW_HW_REASON_LEN 64
#define FLOW_OFFLOAD_DIR_ORIGINAL 0
#define FLOW_OFFLOAD_DIR_REPLY 1
#define FLOW_OFFLOAD_DIR_MAX 2

enum nf_flow_flags {
    NF_FLOW_TEARDOWN,
    NF_FLOW_CLOSING,
    NF_FLOW_WANT_DEL,
    NF_FLOW_HW_DYING,
    NF_FLOW_HW_DEAD,
    NF_FLOW_PENDING,
    NF_FLOW_WANT_STATS,
};

enum nf_flow_hw_state {
    NF_FLOW_HW_UNTRIED,
    NF_FLOW_HW_INSTALLED,
    NF_FLOW_HW_RETRY,
    NF_FLOW_HW_UNSUPPORTED,
    NF_FLOW_HW_REMOVED,
    NF_FLOW_HW_QUARANTINED,
};

struct nf_flow_hw_result {
    int error;
    char reason[NF_FLOW_HW_REASON_LEN];
};

struct nf_flow_hw_dir {
    u32 retry_at;
    u32 attempts;
    int error;
    int stats_error;
    u8 state;
    u8 failures;
    char reason[NF_FLOW_HW_REASON_LEN];
};

struct flow_offload {
    unsigned long flags;
    spinlock_t hw_lock;
    struct nf_flow_hw_dir hw[FLOW_OFFLOAD_DIR_MAX];
    u8 hw_mask;
};

static u32 g_now = 10000U;
#define nf_flowtable_time_stamp g_now

static inline void spin_lock_bh(spinlock_t *l) { assert(++(*l) == 1); }
static inline void spin_unlock_bh(spinlock_t *l) { assert(--(*l) == 0); }
static inline bool test_bit(int bit, const unsigned long *f) { return !!((*f) & (1UL << bit)); }
static inline void set_bit(int bit, unsigned long *f) { (*f) |= (1UL << bit); }
static inline void strscpy(char *dst, const char *src, size_t sz) {
    strncpy(dst, src, sz - 1);
    dst[sz - 1] = '\0';
}

""" + calc_fn + delay_fn + record_fn + exp_fn + r"""

int main(void) {
    /* 1. CPU-adaptive shards: 1->1, 2->2 (ZX279133 dual-core), 3->2, 4+->4 */
    assert(nf_flow_offload_calc_shards(1U) == 1U);
    assert(nf_flow_offload_calc_shards(2U) == 2U);
    assert(nf_flow_offload_calc_shards(3U) == 2U);
    assert(nf_flow_offload_calc_shards(4U) == 4U);
    assert(nf_flow_offload_calc_shards(8U) == 4U);

    /* 2. Tiered -EAGAIN: max(msecs_to_jiffies(250), 1) << min(failures-1, 5) */
    u32 base_eagain = msecs_to_jiffies(250); /* 63 ticks @ HZ=250 (~252ms) */
    assert(nf_flow_hw_retry_delay(-EAGAIN, 1) == (base_eagain << 0));
    assert(nf_flow_hw_retry_delay(-EAGAIN, 2) == (base_eagain << 1));
    assert(nf_flow_hw_retry_delay(-EAGAIN, 3) == (base_eagain << 2));
    assert(nf_flow_hw_retry_delay(-EAGAIN, 4) == (base_eagain << 3));
    assert(nf_flow_hw_retry_delay(-EAGAIN, 5) == (base_eagain << 4));
    assert(nf_flow_hw_retry_delay(-EAGAIN, 6) == (base_eagain << 5));
    assert(nf_flow_hw_retry_delay(-EAGAIN, 7) == (base_eagain << 5)); /* capped */

    /* 3. Tiered -ENOSPC: (16U * HZ) << min(failures-1, 2) -> 16s, 32s, 64s cap */
    assert(nf_flow_hw_retry_delay(-ENOSPC, 1) == 16U * HZ);
    assert(nf_flow_hw_retry_delay(-ENOSPC, 2) == 32U * HZ);
    assert(nf_flow_hw_retry_delay(-ENOSPC, 3) == 64U * HZ);
    assert(nf_flow_hw_retry_delay(-ENOSPC, 4) == 64U * HZ);
    assert(nf_flow_hw_retry_delay(-ENOSPC, 6) == 64U * HZ);

    /* 4. Other transient errors retain 1s..32s */
    assert(nf_flow_hw_retry_delay(-ENOMEM, 1) == 1U * HZ);
    assert(nf_flow_hw_retry_delay(-ENOMEM, 6) == 32U * HZ);

    /* 5. nf_flow_hw_record + nf_flow_offload_expedite_retry:
     *    dir0 = -EAGAIN (expedited!), dir1 = -ENOSPC (MUST be excluded!)
     */
    struct flow_offload flow;
    memset(&flow, 0, sizeof(flow));
    struct nf_flow_hw_result r_eagain = { .error = -EAGAIN, .reason = "peer not ready" };
    struct nf_flow_hw_result r_enospc = { .error = -ENOSPC, .reason = "ikey full" };
    nf_flow_hw_record(&flow, FLOW_OFFLOAD_DIR_ORIGINAL, &r_eagain, true);
    nf_flow_hw_record(&flow, FLOW_OFFLOAD_DIR_ORIGINAL, &r_eagain, true);
    nf_flow_hw_record(&flow, FLOW_OFFLOAD_DIR_REPLY, &r_enospc, true);
    assert(flow.hw[0].state == NF_FLOW_HW_RETRY && flow.hw[0].failures == 2);
    assert(flow.hw[0].retry_at == g_now + (base_eagain << 1));
    assert(flow.hw[1].state == NF_FLOW_HW_RETRY && flow.hw[1].failures == 1);
    u32 enospc_retry_at = g_now + 16U * HZ;
    assert(flow.hw[1].retry_at == enospc_retry_at);

    g_now += 50U;
    nf_flow_offload_expedite_retry(&flow);
    /* dir0 (-EAGAIN) expedited immediately; dir1 (-ENOSPC) untouched! */
    assert(flow.hw[0].failures == 0 && flow.hw[0].retry_at == g_now);
    assert(flow.hw[1].failures == 1 && flow.hw[1].retry_at == enospc_retry_at);

    /* Dying/teardown flows are not expedited */
    nf_flow_hw_record(&flow, FLOW_OFFLOAD_DIR_ORIGINAL, &r_eagain, true);
    u32 orig_retry_at = flow.hw[0].retry_at;
    set_bit(NF_FLOW_TEARDOWN, &flow.flags);
    g_now += 10U;
    nf_flow_offload_expedite_retry(&flow);
    assert(flow.hw[0].retry_at == orig_retry_at && flow.hw[0].failures == 1);
    return 0;
}
"""
        self._compile_and_run(c_src, "backoff_987")

    def test_c_987_want_stats_drain_under_pending_and_split_hw_sync_pending(self):
        if not self.kwork:
            self.skipTest("requires Lima kernel source replay")
        ft_off = (self.kwork / "net/netfilter/nf_flow_table_offload.c").read_text()
        ft_core = (self.kwork / "net/netfilter/nf_flow_table_core.c").read_text()
        handler_fn = _extract_func(ft_off, "static void flow_offload_work_handler(")
        del_fn = _extract_func(ft_off, "void nf_flow_offload_del(")
        sforce_fn = _extract_func(ft_off, "void nf_flow_offload_stats_force(")
        gc_step_fn = _extract_func(ft_core, "static void nf_flow_offload_gc_step(")

        c_src = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#define BIT(n) (1U << (n))
#define WRITE_ONCE(x, v) ((x) = (v))
#define READ_ONCE(x) (x)
#define WARN_ON_ONCE(x) assert(!(x))
#define CONFIG_NF_FLOW_TABLE_CLIENT_STATS 1
#define FLOW_OFFLOAD_DIR_ORIGINAL 0
#define FLOW_OFFLOAD_DIR_REPLY 1
#define FLOW_OFFLOAD_DIR_MAX 2

enum flow_cls_command {
    FLOW_CLS_REPLACE = 1,
    FLOW_CLS_DESTROY = 2,
    FLOW_CLS_STATS = 3,
};

enum nf_flow_flags {
    NF_FLOW_SNAT,
    NF_FLOW_DNAT,
    NF_FLOW_CLOSING,
    NF_FLOW_TEARDOWN,
    NF_FLOW_PENDING,
    NF_FLOW_HW,
    NF_FLOW_HW_DYING,
    NF_FLOW_WANT_DEL,
    NF_FLOW_HW_DEAD,
    NF_FLOW_HW_BIDIRECTIONAL,
    NF_FLOW_HW_ESTABLISHED,
    NF_FLOW_WANT_STATS,
};

enum nf_flow_hw_sync_bits {
    NF_FLOW_SYNC_FORCE_STATS = BIT(0),
    NF_FLOW_SYNC_HW_RESYNC   = BIT(1),
};

struct net { int dummy; };
struct nf_conn { int dummy; };
struct work_struct { void (*fn)(struct work_struct *); };
struct flow_offload_tuple { int dummy; };
struct flow_offload_tuple_rhash { struct flow_offload_tuple tuple; };
struct nf_flowtable {
    struct net *net;
    bool closing;
};
struct flow_offload {
    struct flow_offload_tuple_rhash tuplehash[FLOW_OFFLOAD_DIR_MAX];
    struct nf_conn *ct;
    unsigned long flags;
    u8 hw_mask;
    u64 hw_stats_next;
};
struct flow_offload_work {
    enum flow_cls_command cmd;
    struct nf_flowtable *flowtable;
    struct flow_offload *flow;
    struct work_struct work;
};

#define container_of(ptr, type, member) ((type *)((char *)(ptr) - __builtin_offsetof(type, member)))
#define INIT_WORK(w, f) ((w)->fn = (f))
#define kfree(p) free(p)
#define read_pnet(pp) (*(pp))
#define smp_mb__before_atomic() do {} while (0)
#define smp_mb__after_atomic() do {} while (0)
#define NF_FLOW_TABLE_STAT_DEC_ATOMIC(net, f) do { (void)(net); } while (0)

static inline bool test_bit(int b, const unsigned long *f) { return !!((*f) & (1UL << b)); }
static inline void set_bit(int b, unsigned long *f) { (*f) |= (1UL << b); }
static inline void clear_bit(int b, unsigned long *f) { (*f) &= ~(1UL << b); }
static inline bool test_and_set_bit(int b, unsigned long *f) {
    bool old = test_bit(b, f);
    set_bit(b, f);
    return old;
}
static inline bool test_and_clear_bit(int b, unsigned long *f) {
    bool old = test_bit(b, f);
    clear_bit(b, f);
    return old;
}

static bool nf_flowtable_closing(const struct nf_flowtable *t) { return t->closing; }
static bool nf_flow_offload_has_hw(const struct flow_offload *f) { return f->hw_mask != 0; }

static int g_add_calls, g_del_calls, g_stats_calls, g_requeue_calls;
static int g_expedite_calls, g_normal_stats_calls, g_normal_add_calls;
static struct flow_offload_work *g_queued_work;
static void (*g_during_add_hook)(struct nf_flowtable *, struct flow_offload *);
static bool g_stats_saw_pending;

static void flow_offload_work_add(struct flow_offload_work *o) {
    g_add_calls++;
    o->flow->hw_mask = 1;
    if (g_during_add_hook)
        g_during_add_hook(o->flowtable, o->flow);
}
static void flow_offload_work_stats(struct flow_offload_work *o) {
    g_stats_calls++;
    g_stats_saw_pending = test_bit(NF_FLOW_PENDING, &o->flow->flags);
}
static void flow_offload_work_del(struct flow_offload_work *o) {
    g_del_calls++;
    set_bit(NF_FLOW_HW_DEAD, &o->flow->flags);
}
static void flow_offload_queue_work(struct flow_offload_work *o) {
    g_requeue_calls++;
    g_queued_work = o;
}
static struct flow_offload_work *
nf_flow_offload_work_alloc(struct nf_flowtable *t, struct flow_offload *f, unsigned int cmd) {
    if (test_and_set_bit(NF_FLOW_PENDING, &f->flags))
        return NULL;
    struct flow_offload_work *o = calloc(1, sizeof(*o));
    assert(o);
    o->cmd = cmd;
    o->flowtable = t;
    o->flow = f;
    return o;
}

/* Stubs for nf_flow_offload_gc_step */
static bool nf_flow_sqm_should_teardown(struct net *n, struct flow_offload *f) { (void)n; (void)f; return false; }
static bool nf_flow_has_expired(const struct flow_offload *f) { (void)f; return false; }
static bool nf_ct_is_dying(const struct nf_conn *c) { (void)c; return false; }
static bool nf_flow_dst_check(const struct flow_offload_tuple *t) { (void)t; return true; }
static bool nf_flow_custom_gc(struct nf_flowtable *ft, struct flow_offload *f) { (void)ft; (void)f; return false; }
static void nf_flow_table_extend_ct_timeout(struct nf_conn *c) { (void)c; }
static void nf_flow_table_extend_bcm_nat_expect(struct nf_conn *c) { (void)c; }
static void nf_flow_clients_deactivate(struct flow_offload *f) { (void)f; }
static void nf_flow_sqm_flow_deactivate(struct flow_offload *f) { (void)f; }
static void flow_offload_teardown(struct flow_offload *f) { set_bit(NF_FLOW_TEARDOWN, &f->flags); }
static void flow_offload_del(struct nf_flowtable *ft, struct flow_offload *f) { (void)ft; (void)f; }
static void nf_flow_offload_expedite_retry(struct flow_offload *f) { (void)f; g_expedite_calls++; }
static void nf_flow_offload_add(struct nf_flowtable *ft, struct flow_offload *f) { (void)ft; (void)f; g_normal_add_calls++; }
static void nf_flow_offload_stats(struct nf_flowtable *ft, struct flow_offload *f) { (void)ft; (void)f; g_normal_stats_calls++; }

""" + handler_fn + del_fn + sforce_fn + gc_step_fn + r"""

static void hook_force_stats_while_pending(struct nf_flowtable *t, struct flow_offload *f) {
    /* Simulates GC calling nf_flow_offload_stats_force while REPLACE holds PENDING */
    assert(test_bit(NF_FLOW_PENDING, &f->flags));
    nf_flow_offload_stats_force(t, f);
    assert(test_bit(NF_FLOW_WANT_STATS, &f->flags));
}

static void hook_force_stats_then_del_while_pending(struct nf_flowtable *t, struct flow_offload *f) {
    nf_flow_offload_stats_force(t, f);
    assert(test_bit(NF_FLOW_WANT_STATS, &f->flags));
    nf_flow_offload_del(t, f);
    /* DEL must clear WANT_STATS and set WANT_DEL */
    assert(!test_bit(NF_FLOW_WANT_STATS, &f->flags));
    assert(test_bit(NF_FLOW_WANT_DEL, &f->flags));
}

int main(void) {
    struct net net = {};
    struct nf_conn ct = {};
    struct nf_flowtable ft = { .net = &net, .closing = false };
    struct flow_offload flow;

    /* 1. stats_force called while NF_FLOW_PENDING is set -> drained inside handler BEFORE clearing PENDING! */
    memset(&flow, 0, sizeof(flow));
    flow.ct = &ct;
    set_bit(NF_FLOW_HW, &flow.flags);
    struct flow_offload_work *w = nf_flow_offload_work_alloc(&ft, &flow, FLOW_CLS_REPLACE);
    assert(w && test_bit(NF_FLOW_PENDING, &flow.flags));
    g_during_add_hook = hook_force_stats_while_pending;
    g_add_calls = g_stats_calls = g_del_calls = 0;
    g_stats_saw_pending = false;
    flow_offload_work_handler(&w->work);
    assert(g_add_calls == 1);
    assert(g_stats_calls == 1);
    assert(g_stats_saw_pending); /* Drained strictly BEFORE clearing NF_FLOW_PENDING */
    assert(!test_bit(NF_FLOW_PENDING, &flow.flags));
    assert(!test_bit(NF_FLOW_WANT_STATS, &flow.flags));

    /* 2. WANT_DEL clears WANT_STATS and runs DEL instead of post-delete STATS */
    memset(&flow, 0, sizeof(flow));
    flow.ct = &ct;
    set_bit(NF_FLOW_HW, &flow.flags);
    w = nf_flow_offload_work_alloc(&ft, &flow, FLOW_CLS_REPLACE);
    g_during_add_hook = hook_force_stats_then_del_while_pending;
    g_add_calls = g_stats_calls = g_del_calls = 0;
    flow_offload_work_handler(&w->work);
    assert(g_add_calls == 1 && g_del_calls == 1 && g_stats_calls == 0);
    assert(test_bit(NF_FLOW_HW_DEAD, &flow.flags));
    assert(!test_bit(NF_FLOW_WANT_STATS, &flow.flags));
    assert(!test_bit(NF_FLOW_PENDING, &flow.flags));

    /* 3. gc_step split FORCE_STATS vs HW_RESYNC (including under PENDING!) */
    memset(&flow, 0, sizeof(flow));
    flow.ct = &ct;
    flow.hw_mask = 1;
    set_bit(NF_FLOW_HW, &flow.flags);
    set_bit(NF_FLOW_PENDING, &flow.flags);
    g_expedite_calls = g_requeue_calls = 0;
    /* FORCE_STATS alone under PENDING -> sets WANT_STATS, does NOT call expedite_retry */
    nf_flow_offload_gc_step(&ft, &flow, (void *)(unsigned long)NF_FLOW_SYNC_FORCE_STATS);
    assert(test_bit(NF_FLOW_WANT_STATS, &flow.flags));
    assert(g_expedite_calls == 0);
    clear_bit(NF_FLOW_WANT_STATS, &flow.flags);

    /* HW_RESYNC | FORCE_STATS under PENDING -> calls expedite_retry AND sets WANT_STATS */
    nf_flow_offload_gc_step(&ft, &flow,
                            (void *)(unsigned long)(NF_FLOW_SYNC_FORCE_STATS | NF_FLOW_SYNC_HW_RESYNC));
    assert(test_bit(NF_FLOW_WANT_STATS, &flow.flags));
    assert(g_expedite_calls == 1);

    /* Normal (!PENDING) FORCE_STATS alone -> allocates STATS work, does NOT call expedite_retry */
    clear_bit(NF_FLOW_PENDING, &flow.flags);
    clear_bit(NF_FLOW_WANT_STATS, &flow.flags);
    g_expedite_calls = g_requeue_calls = g_normal_add_calls = g_normal_stats_calls = 0;
    g_queued_work = NULL;
    nf_flow_offload_gc_step(&ft, &flow, (void *)(unsigned long)NF_FLOW_SYNC_FORCE_STATS);
    assert(g_expedite_calls == 0 && g_normal_add_calls == 1 && g_normal_stats_calls == 0);
    assert(g_requeue_calls == 1 && g_queued_work && g_queued_work->cmd == FLOW_CLS_STATS);
    free(g_queued_work);
    g_queued_work = NULL;

    /* Normal (!PENDING) HW_RESYNC | FORCE_STATS -> calls expedite_retry AND queues STATS */
    clear_bit(NF_FLOW_PENDING, &flow.flags);
    g_expedite_calls = g_requeue_calls = 0;
    nf_flow_offload_gc_step(&ft, &flow,
                            (void *)(unsigned long)(NF_FLOW_SYNC_FORCE_STATS | NF_FLOW_SYNC_HW_RESYNC));
    assert(g_expedite_calls == 1 && g_requeue_calls == 1 && g_queued_work);
    free(g_queued_work);
    return 0;
}
"""
        self._compile_and_run(c_src, "want_stats_987")

    def test_lima_aarch64_kernel_compile_777_987_988(self):
        if not self.kwork or not self.build:
            self.skipTest("limactl not installed")
        build = self.build
        tar_data = subprocess.run(
            ["tar", "-cf", "-", "-C", str(self.kwork), "."],
            capture_output=True, check=True,
        ).stdout
        remote_script = f"""
set -euo pipefail
export STAGING_DIR={shlex.quote(build.staging)}
TMPD=$(mktemp -d /tmp/wave2-ft-ktest.XXXXXX)
trap 'rm -rf "$TMPD"' EXIT
tar -xf - -C "$TMPD"
cd {shlex.quote(build.kernel)}
python3 - "$TMPD" {shlex.quote(build.gcc)} <<'INNER_PY'
import shlex, subprocess, sys
from pathlib import Path

tmpd = Path(sys.argv[1])
gcc = sys.argv[2]
raw_cmd = Path("drivers/net/.tun.o.cmd").read_text().splitlines()[0]
prefix = "savedcmd_drivers/net/tun.o := "
assert raw_cmd.startswith(prefix), raw_cmd[:80]
toks = shlex.split(raw_cmd[len(prefix):])

base_args = [
    gcc,
    f"-I{{tmpd}}/include",
    f"-I{{tmpd}}/include/uapi",
    f"-I{{tmpd}}/drivers/net/ethernet/zte",
    "-DCONFIG_NET_FOU=1",
    "-DCONFIG_NET_FOU_IP_TUNNELS=1",
    "-DCONFIG_CFG80211_HEADERS=1",
]
i = 1
while i < len(toks):
    t = toks[i]
    if t == "-c":
        i += 1
        continue
    if t == "-o":
        i += 2
        continue
    if (
        t.startswith("-Wp,-MMD,")
        or t.startswith("-DKBUILD_")
        or t.startswith("-D__KBUILD_")
        or t == "-DMODULE"
    ):
        i += 1
        continue
    if t.startswith("-Idrivers/net") or t.endswith("/drivers/net") or t.endswith("/tun.c"):
        i += 1
        continue
    base_args.append(t)
    i += 1

for rel, mod in {self.COMPILE_TARGETS!r}:
    src = tmpd / rel
    obj = tmpd / (Path(rel).stem + ".o")
    args = (
        base_args
        + [
            f"-I{{tmpd}}/{{Path(rel).parent}}",
            "-Wall",
            "-Werror",
            f'-DKBUILD_BASENAME="{{Path(rel).stem}}"',
            f'-DKBUILD_MODNAME="{{mod}}"',
            f'-DKBUILD_MODFILE="{{rel[:-2]}}"',
            f"-D__KBUILD_MODNAME={{mod}}",
            "-c",
            "-o",
            str(obj),
            str(src),
        ]
    )
    res = subprocess.run(args, capture_output=True, text=True)
    if res.returncode != 0:
        print("COMPILE FAIL", rel, file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    assert not res.stderr.strip(), f"Unexpected warnings in {{rel}}: {{res.stderr}}"
    ft = subprocess.run(["file", str(obj)], capture_output=True, text=True, check=True).stdout
    assert "ELF 64-bit LSB relocatable, ARM aarch64" in ft, ft
    print("OK", rel, "->", obj.stat().st_size, "bytes")
INNER_PY
"""
        cr = subprocess.run(
            ["limactl", "shell", LIMA_VM, "bash", "-lc", remote_script],
            input=tar_data, capture_output=True, check=False,
        )
        self.assertEqual(
            cr.returncode, 0,
            f"Lima aarch64 compile failed:\n{cr.stdout.decode(errors='replace')}\n{cr.stderr.decode(errors='replace')}",
        )


if __name__ == "__main__":
    unittest.main()
