#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Wave-1 S3/S2a contract & behavioral verification:
- ZX279133 Cortex-A53 64 KiB contpte mTHP Kconfig + dead ARM64_CE removal
- Every-boot 64 KiB mTHP activation (64kB=always, 2048kB=never, enabled=madvise)
- System OpenSSL Options = KTLS offload with devcrypto disabled by default
- Rust zte-core Cortex-A53 target-cpu without ARMv8 CE (+ hot-crate opt-level="s")
- ksmbd SMB3 multi-credit & 1 MiB I/O template tuning preserving on-demand hooks
"""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from ferro_test_bin import run_applet

KCONFIG = ROOT / "target/linux/zte/zx279133/config-7.3"
BOOT_INIT = ROOT / "target/linux/zte/zx279133/base-files/etc/init.d/zx279132-cpufreq"
BOOT_TUNE_RS = ROOT / "package/zte/zte-rs/crates/ferro-ops/src/boot_tune.rs"
OPENSSL_MK = ROOT / "package/libs/openssl/Makefile"
OPENSSL_CFG_IN = ROOT / "package/libs/openssl/Config.in"
OPENSSL_INIT = ROOT / "package/libs/openssl/files/openssl.init"
OPENSSL_DEVCRYPTO_CNF = ROOT / "package/libs/openssl/files/devcrypto.cnf"
OPENSSL_P150 = ROOT / "package/libs/openssl/patches/150-openssl.cnf-add-engines-conf.patch"
OPENSSL_P155 = ROOT / "package/libs/openssl/patches/155-openssl.cnf-enable-ktls-ssl-conf.patch"
ZTE_CORE_MK = ROOT / "package/zte/zte-core/Makefile"
ZTE_RS_TOML = ROOT / "package/zte/zte-rs/Cargo.toml"
PREPARE_KSMBD = ROOT / "scripts/zwrt/prepare-ksmbd.py"
KSMBD_POLICY = ROOT / "target/linux/zte/zx279133/base-files/lib/functions/zwrt-ksmbd.sh"

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

# Minimal excerpt of upstream jjm2473/packages net/ksmbd-tools/files/ksmbd.conf.template
UPSTREAM_KSMBD_TEMPLATE = """\
[global]
\tnetbios name = |NAME|
\tserver string = |DESCRIPTION|
\tworkgroup = |WORKGROUP|
\tinterfaces = |INTERFACES|
\tbind interfaces only = yes
\tipc timeout = 20
\tdeadtime = 15
\tmap to guest = Bad User
\tserver signing = auto
"""

MINIMAL_KSMBD_INIT = r'''#!/bin/sh /etc/rc.common
USE_PROCD=1
smb_add_share()
{
    config_get_sane name "$1" name
    config_get_sane path "$1" path
    printf '[%s]\npath = %s\n' "$name" "$path" >>"$CONF"
}
init_config()
{
    printf '[global]\n' >"$CONF"
    config_foreach smb_add_share share
}
service_triggers()
{
    procd_add_reload_trigger "dhcp" "system" "ksmbd"
}
start_service()
{
    init_config
    modprobe ksmbd
    procd_set_param command /usr/sbin/ksmbd.mountd --n
}
stop_service()
{
    echo stop
}
'''


def _assert_unified_patch_hygiene(tc: unittest.TestCase, patch_path: Path) -> str:
    text = patch_path.read_text(encoding="utf-8")
    in_hunk = False
    exp_old = exp_new = got_old = got_new = 0
    hunk_hdr = ""
    hunks = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        m = HUNK_RE.match(line)
        if m:
            if in_hunk:
                tc.assertEqual((got_old, got_new), (exp_old, exp_new), f"{patch_path.name}: unbalanced {hunk_hdr}")
            in_hunk = True
            hunks += 1
            hunk_hdr = f"line {lineno}: {line}"
            exp_old = int(m.group(2)) if m.group(2) is not None else 1
            exp_new = int(m.group(4)) if m.group(4) is not None else 1
            got_old = got_new = 0
            continue
        if not in_hunk:
            continue
        if line.startswith(("--- ", "+++ ", "diff ")):
            tc.assertEqual((got_old, got_new), (exp_old, exp_new), f"{patch_path.name}: unbalanced {hunk_hdr}")
            in_hunk = False
            continue
        if line.startswith("\\ No newline at end of file"):
            continue
        if line.startswith("+"):
            got_new += 1
            tc.assertFalse(line.endswith((" ", "\t")), f"{patch_path.name}:{lineno}: trailing ws: {line!r}")
        elif line.startswith("-"):
            got_old += 1
        elif line.startswith(" ") or line == "":
            got_old += 1
            got_new += 1
        else:
            tc.assertEqual((got_old, got_new), (exp_old, exp_new), f"{patch_path.name}: unbalanced {hunk_hdr}")
            in_hunk = False
    if in_hunk:
        tc.assertEqual((got_old, got_new), (exp_old, exp_new), f"{patch_path.name}: unbalanced {hunk_hdr}")
    tc.assertGreater(hunks, 0, f"{patch_path.name}: no diff hunks")
    return text


class ApexS3MthpKtlsTests(unittest.TestCase):
    def test_kernel_config_mthp_and_no_dead_arm64_ce(self):
        lines = set(KCONFIG.read_text(encoding="utf-8").splitlines())

        # 64 KiB contpte mTHP enabled in madvise mode, 2 MiB never always, hugetlbfs off
        for required in (
            "CONFIG_ARM64_CONTPTE=y",
            "CONFIG_TRANSPARENT_HUGEPAGE=y",
            "# CONFIG_TRANSPARENT_HUGEPAGE_ALWAYS is not set",
            "CONFIG_TRANSPARENT_HUGEPAGE_MADVISE=y",
            "# CONFIG_TRANSPARENT_HUGEPAGE_NEVER is not set",
            "CONFIG_TRANSPARENT_HUGEPAGE_SHMEM_HUGE_NEVER=y",
            "CONFIG_TRANSPARENT_HUGEPAGE_TMPFS_HUGE_NEVER=y",
            "# CONFIG_READ_ONLY_THP_FOR_FS is not set",
            "# CONFIG_HUGETLBFS is not set",
            "CONFIG_TLS=y",
            "# CONFIG_TCP_CONG_BBR is not set",
        ):
            self.assertIn(required, lines, f"missing Kconfig line: {required}")

        for forbidden in (
            "# CONFIG_ARM64_CONTPTE is not set",
            "# CONFIG_TRANSPARENT_HUGEPAGE is not set",
            "CONFIG_TRANSPARENT_HUGEPAGE_ALWAYS=y",
            "CONFIG_READ_ONLY_THP_FOR_FS=y",
            "CONFIG_HUGETLBFS=y",
        ):
            self.assertNotIn(forbidden, lines, f"forbidden Kconfig line: {forbidden}")

        # Dead ARMv8 Crypto Extensions objects disabled; NEON / BS AES preserved
        for dead_ce in (
            "CONFIG_CRYPTO_GHASH_ARM64_CE",
            "CONFIG_CRYPTO_AES_ARM64_CE_BLK",
            "CONFIG_CRYPTO_AES_ARM64_CE_CCM",
        ):
            self.assertIn(f"# {dead_ce} is not set", lines)
            self.assertNotIn(f"{dead_ce}=y", lines)
            self.assertNotIn(f"{dead_ce}=m", lines)

        self.assertIn("CONFIG_CRYPTO_AES_ARM64_NEON_BLK=y", lines)
        self.assertIn("CONFIG_CRYPTO_AES_ARM64_BS=y", lines)

    def test_boot_init_mthp_64k_always_2m_never_behavioral(self):
        # 1) Thin shell wrapper delegates both boot() and start() to `/usr/sbin/ferro-ops boot-tune`.
        script_text = BOOT_INIT.read_text(encoding="utf-8")
        subprocess.run(["sh", "-n", str(BOOT_INIT)], check=True)
        self.assertIn("START=18", script_text)
        self.assertIn("/usr/sbin/ferro-ops boot-tune", script_text)
        boot_body = script_text.split("boot() {", 1)[1].split("}", 1)[0]
        start_body = script_text.split("start() {", 1)[1].split("}", 1)[0]
        self.assertIn("/usr/sbin/ferro-ops boot-tune", boot_body)
        self.assertIn("/usr/sbin/ferro-ops boot-tune", start_body)

        # 2) Pure-Rust `ferro-ops/src/boot_tune.rs` enforces all mTHP 64KiB / min_free_kbytes=12288 /
        #    exact `zte,zx279132` gating invariants.
        boot_tune_src = BOOT_TUNE_RS.read_text(encoding="utf-8")
        for expected in (
            "pub const DEFAULT_MIN_FREE_KBYTES: u32 = 12_288;",
            'pub const THP_SYSFS_DIR: &str = "/sys/kernel/mm/transparent_hugepage";',
            '("enabled", "madvise\\n")',
            '("defrag", "madvise\\n")',
            '("hugepages-64kB/enabled", "always\\n")',
            '("hugepages-2048kB/enabled", "never\\n")',
            'raw.split(|&b| b == 0).any(|entry| entry == b"zte,zx279132")',
            "if !is_zx279132_soc(root)",
        ):
            self.assertIn(expected, boot_tune_src)

        # 3) Behavioral execution of real pure-Rust `ferro-ops boot-tune` on mock ZX279133 sysroot:
        #    activates 64KiB mTHP, restores min_free_kbytes=12288, and leaves ZX279133 CPUFreq/IRQ untouched.
        zram_conf = ROOT / "target/linux/zte/zx279133/base-files/etc/sysctl.d/90-g100s-zram.conf"
        with tempfile.TemporaryDirectory(prefix="mthp-boot-") as tmp:
            root = Path(tmp)
            thp = root / "sys/kernel/mm/transparent_hugepage"
            (thp / "hugepages-64kB").mkdir(parents=True)
            (thp / "hugepages-2048kB").mkdir(parents=True)
            (thp / "enabled").write_text("always\n", encoding="utf-8")
            (thp / "defrag").write_text("always\n", encoding="utf-8")
            (thp / "hugepages-64kB/enabled").write_text("inherit\n", encoding="utf-8")
            (thp / "hugepages-2048kB/enabled").write_text("always\n", encoding="utf-8")

            min_free = root / "proc/sys/vm/min_free_kbytes"
            min_free.parent.mkdir(parents=True)
            min_free.write_text("18160\n", encoding="utf-8")

            zram_dst = root / "etc/sysctl.d/90-g100s-zram.conf"
            zram_dst.parent.mkdir(parents=True)
            zram_dst.write_text(zram_conf.read_text(encoding="utf-8"), encoding="utf-8")

            dt_compat = root / "proc/device-tree/compatible"
            dt_compat.parent.mkdir(parents=True)
            dt_compat.write_bytes(b"zte,g100s-17n3\0zte,zx279133\0")

            pol0 = root / "sys/devices/system/cpu/cpufreq/policy0"
            pol0.mkdir(parents=True)
            (pol0 / "scaling_governor").write_text("userspace\n", encoding="utf-8")
            (pol0 / "scaling_available_governors").write_text("userspace performance schedutil\n", encoding="utf-8")
            (root / "proc/interrupts").write_text(" 44: 10 0 GICv3 76 Level zx-woe0-rx\n", encoding="utf-8")
            aff44 = root / "proc/irq/44/smp_affinity"
            aff44.parent.mkdir(parents=True)
            aff44.write_text("2\n", encoding="utf-8")

            res = run_applet("ferro-ops", "boot-tune", "--sysfs-root", str(root))
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual((thp / "enabled").read_text(encoding="utf-8").strip(), "madvise")
            self.assertEqual((thp / "defrag").read_text(encoding="utf-8").strip(), "madvise")
            self.assertEqual((thp / "hugepages-64kB/enabled").read_text(encoding="utf-8").strip(), "always")
            self.assertEqual((thp / "hugepages-2048kB/enabled").read_text(encoding="utf-8").strip(), "never")
            self.assertEqual(min_free.read_text(encoding="utf-8").strip(), "12288")
            # ZX279133 must NOT have its userspace governor promoted or IRQs rewritten by ZX279132 branch
            self.assertEqual((pol0 / "scaling_governor").read_text(encoding="utf-8").strip(), "userspace")
            self.assertEqual(aff44.read_text(encoding="utf-8").strip(), "2")

            # 4) Exact `zte,zx279132` 4-core DT compatible enables schedutil promotion + single-bit IRQ pinning
            dt_compat.write_bytes(b"zte,zx279132-board\0zte,zx279132\0")
            (root / "sys/devices/system/cpu/cpu3").mkdir(parents=True)
            (root / "proc/cpuinfo").write_text(
                "processor\t: 0\nprocessor\t: 1\nprocessor\t: 2\nprocessor\t: 3\n",
                encoding="utf-8",
            )
            res_132 = run_applet("ferro-ops", "boot-tune", "--sysfs-root", str(root))
            self.assertEqual(res_132.returncode, 0, res_132.stderr)
            self.assertEqual((pol0 / "scaling_governor").read_text(encoding="utf-8").strip(), "schedutil")
            self.assertEqual(aff44.read_text(encoding="utf-8").strip(), "4")

            # 5) Missing THP sysfs & sysctl files must still succeed cleanly (idempotent & non-fatal)
            empty_root = root / "empty"
            empty_root.mkdir()
            res_missing = run_applet("ferro-ops", "boot-tune", "--sysfs-root", str(empty_root))
            self.assertEqual(res_missing.returncode, 0, res_missing.stderr)

    def test_openssl_ktls_enabled_and_devcrypto_disabled_by_default(self):
        p155 = _assert_unified_patch_hygiene(self, OPENSSL_P155)
        self.assertIn("+ssl_conf = ssl_sect", p155)
        self.assertIn("+[ssl_sect]", p155)
        self.assertIn("+system_default = system_default_sect", p155)
        self.assertIn("+[system_default_sect]", p155)
        self.assertIn("+Options = KTLS", p155)

        # Replay 150 + 155 with -F 0 against an upstream OpenSSL 3.5.9 apps/openssl.cnf skeleton
        p150 = OPENSSL_P150.read_text(encoding="utf-8")
        # Mirrors apps/openssl.cnf from OpenSSL 3.5.9 (PKG_VERSION in
        # package/libs/openssl/Makefile): lines 1-42 are elided into pads, lines
        # 43-75 are verbatim so patches 150/155 apply at their exact hunks with
        # zero offset/fuzz (mirroring the real build-time patch chain).
        skeleton = "\n".join(
            [f"# pad {i}" for i in range(1, 43)]
            + [
                "tsa_policy3 = 1.2.3.4.5.7",
                "",
                "# For FIPS",
                "# Optionally include a file that is generated by the OpenSSL fipsinstall",
                "# application. This file contains configuration data required by the OpenSSL",
                "# fips provider. It contains a named section e.g. [fips_sect] which is",
                "# referenced from the [provider_sect] below.",
                "# Refer to the OpenSSL security policy for more information.",
                "# .include fipsmodule.cnf",
                "",
                "[openssl_init]",
                "providers = provider_sect",
                "",
                "# List of providers to load",
                "[provider_sect]",
                "default = default_sect",
                "# The fips section name should match the section name inside the",
                "# included fipsmodule.cnf.",
                "# fips = fips_sect",
                "",
                "# If no providers are activated explicitly, the default one is activated implicitly.",
                "# See man 7 OSSL_PROVIDER-default for more details.",
                "#",
                "# If you add a section explicitly activating any other provider(s), you most",
                "# probably need to explicitly activate the default provider, otherwise it",
                "# becomes unavailable in openssl.  As a consequence applications depending on",
                "# OpenSSL may not work correctly which could lead to significant system",
                "# problems including inability to remotely access the system.",
                "[default_sect]",
                "# activate = 1",
                "",
                "",
                "####################################################################",
            ]
        ) + "\n"
        with tempfile.TemporaryDirectory(prefix="ossl-patch-") as tmp:
            d = Path(tmp)
            (d / "apps").mkdir()
            (d / "apps/openssl.cnf").write_text(skeleton, encoding="utf-8")
            for label, patch_txt in (("150", p150), ("155", p155)):
                res = subprocess.run(
                    ["patch", "-p1", "-f", "-F", "0"],
                    cwd=d,
                    input=patch_txt,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"patch {label} failed:\n{res.stdout}\n{res.stderr}")
                self.assertNotIn("fuzz", res.stdout.lower())
                if label == "155":
                    self.assertNotIn("offset", res.stdout.lower())
            final_cnf = (d / "apps/openssl.cnf").read_text(encoding="utf-8")
            self.assertIn("ssl_conf = ssl_sect\n", final_cnf)
            self.assertIn("[ssl_sect]\nsystem_default = system_default_sect\n", final_cnf)
            self.assertIn("[system_default_sect]\nOptions = KTLS\n", final_cnf)

        mk = OPENSSL_MK.read_text(encoding="utf-8")
        self.assertRegex(mk, r"(?m)^PKG_RELEASE:=3$")
        self.assertIn("CONFIG_TARGET_zte_zx279133", mk)
        self.assertIn("$(if $(CONFIG_OPENSSL_WITH_KTLS),,", mk)
        self.assertIn("s!ssl_conf = ssl_sect!#&!", mk)

        # Verify ZX279133 overrides libopenssl-devcrypto/postinst to option enabled '0'
        m = re.search(
            r"ifdef CONFIG_TARGET_zte_zx279133\s+define Package/libopenssl-devcrypto/postinst(.*?)endef\s+endif",
            mk,
            flags=re.S,
        )
        self.assertIsNotNone(m, "Missing TARGET_zte_zx279133 override for libopenssl-devcrypto/postinst")
        postinst = m.group(1)
        self.assertIn("config engine 'devcrypto'", postinst)
        self.assertIn("option enabled '0'", postinst)
        self.assertNotIn("option enabled '1'", postinst)

        # Behavioral test: openssl.init with enabled=0 must NOT emit devcrypto=devcrypto_sect
        with tempfile.TemporaryDirectory(prefix="ossl-init-") as tmp:
            d = Path(tmp)
            eng_out = d / "engines.cnf"
            prov_out = d / "providers.cnf"
            mod_dir = d / "modules.cnf.d"
            mod_dir.mkdir()
            (mod_dir / "devcrypto.cnf").write_text(OPENSSL_DEVCRYPTO_CNF.read_text(encoding="utf-8"), encoding="utf-8")
            eng_dir = d / "engines-3"
            eng_dir.mkdir()
            (eng_dir / "devcrypto.so").write_bytes(b"")

            init_src = "\n".join(OPENSSL_INIT.read_text(encoding="utf-8").splitlines()[1:])
            init_src = (
                init_src
                .replace("/var/etc/ssl/engines.cnf", str(eng_out))
                .replace("/var/etc/ssl/providers.cnf", str(prov_out))
                .replace("%ENGINES_DIR%", str(eng_dir))
                .replace("/etc/ssl/modules.cnf.d/*", f"{mod_dir}/*")
            )
            harness = (
                "config_load() { :; }\n"
                "config_foreach() { [ \"$2\" = engine ] && \"$1\" devcrypto; }\n"
                "config_get_bool() {\n"
                "  case \"$3\" in\n"
                "    builtin) eval \"$1=0\" ;;\n"
                "    enabled) eval \"$1=0\" ;;\n"
                "    force) eval \"$1=0\" ;;\n"
                "  esac\n"
                "}\n"
                + init_src
                + "\nstart >/dev/null 2>&1 || true\n"
            )
            subprocess.run(["sh", "-c", harness], check=True)
            self.assertTrue(eng_out.is_file())
            self.assertNotIn("devcrypto", eng_out.read_text(encoding="utf-8"))

        cfg_in = OPENSSL_CFG_IN.read_text(encoding="utf-8")
        self.assertRegex(cfg_in, r"config OPENSSL_WITH_KTLS[\s\S]*?default y if TARGET_zte_zx279133")

    def test_rust_cortex_a53_no_crypto_and_hot_crate_profiles(self):
        mk = ZTE_CORE_MK.read_text(encoding="utf-8")
        self.assertIn("-C target-cpu=cortex-a53 -C target-feature=-crypto", mk)
        self.assertIn("-C target-feature=-aes,-sha2", mk)
        self.assertIn("-C target-feature=-crt-static", mk)
        for bad in ("+crypto", "+aes", "+sha1", "+sha2", "+pmull"):
            self.assertNotIn(bad, mk, f"Forbidden ARMv8 CE flag in zte-core/Makefile: {bad}")

        if shutil.which("make"):
            # Extract the RUST_* flag block and evaluate for both aarch64 and x86_64
            snippet = mk[mk.index("RUST_BASE_FLAGS :=") : mk.index("define Build/Compile")]
            for env_vars, expect_a53 in (
                ("ARCH=aarch64\nCONFIG_aarch64=y\n", True),
                ("ARCH=aarch64\n", True),
                ("CONFIG_aarch64=y\n", True),
                ("ARCH=x86_64\nCONFIG_TARGET_x86_64=y\n", False),
            ):
                script = env_vars + snippet + "\nall:\n\t@echo $(RUST_TARGET_FLAGS)\n"
                res = subprocess.run(["make", "-s", "-f", "-"], input=script, text=True, capture_output=True, check=True)
                flags = res.stdout.strip()
                self.assertIn("-C target-feature=-crt-static", flags)
                if expect_a53:
                    self.assertIn("-C target-cpu=cortex-a53 -C target-feature=-crypto", flags)
                    self.assertIn("-C target-feature=-aes,-sha2", flags)
                else:
                    self.assertNotIn("cortex-a53", flags)

        if shutil.which("rustc"):
            res = subprocess.run(
                [
                    "rustc",
                    "--target",
                    "aarch64-unknown-linux-musl",
                    "--print",
                    "cfg",
                    "-C",
                    "target-cpu=cortex-a53",
                    "-C",
                    "target-feature=-crypto",
                    "-C",
                    "target-feature=-aes,-sha2",
                    "-C",
                    "target-feature=-crt-static",
                ],
                text=True,
                capture_output=True,
                check=True,
            )
            cfg_lines = set(res.stdout.splitlines())
            self.assertNotIn('target_feature="aes"', cfg_lines)
            self.assertNotIn('target_feature="sha2"', cfg_lines)
            self.assertNotIn('target_feature="crt-static"', cfg_lines)
            self.assertIn('target_feature="neon"', cfg_lines)

        cargo = tomllib.loads(ZTE_RS_TOML.read_text(encoding="utf-8"))
        rel = cargo["profile"]["release"]
        self.assertEqual(rel["opt-level"], "z")
        self.assertEqual(rel["lto"], "fat")
        self.assertEqual(rel["codegen-units"], 1)
        pkg_overrides = rel["package"]
        for crate in ("zte-sqm-engine", "ferro-apid", "zte-npu-ctl"):
            self.assertEqual(pkg_overrides[crate]["opt-level"], "s")

    def test_ksmbd_template_smb3_multicredit_and_invariants(self):
        with tempfile.TemporaryDirectory(prefix="ksmbd-tpl-") as tmp:
            root = Path(tmp).resolve()
            feed_dir = root / "feeds/packages/net/ksmbd-tools/files"
            feed_dir.mkdir(parents=True)
            init_path = feed_dir / "ksmbd.init"
            tpl_path = feed_dir / "ksmbd.conf.template"
            init_path.write_text(MINIMAL_KSMBD_INIT, encoding="utf-8")
            tpl_path.write_text(UPSTREAM_KSMBD_TEMPLATE, encoding="utf-8")

            policy_path = root / "target/linux/zte/zx279133/base-files/lib/functions/zwrt-ksmbd.sh"
            policy_path.parent.mkdir(parents=True)
            policy_path.write_text(KSMBD_POLICY.read_text(encoding="utf-8"), encoding="utf-8")

            def run_prep(*args, ok=True):
                p = subprocess.run(
                    [sys.executable, str(PREPARE_KSMBD), "--root", str(root), *args],
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(p.returncode == 0, ok, p.stderr)
                return p

            # Before apply: --check fails
            run_prep("--check", ok=False)

            # First apply updates both ksmbd.init and ksmbd.conf.template
            run_prep()
            tpl_once = tpl_path.read_text(encoding="utf-8")
            self.assertIn("smb2 max credits = 512", tpl_once)
            self.assertIn("smb2 max read = 1048576", tpl_once)
            self.assertIn("smb2 max write = 1048576", tpl_once)
            self.assertIn("zwrt_ksmbd_active", init_path.read_text(encoding="utf-8"))

            # Idempotence + --check pass
            run_prep()
            self.assertEqual(tpl_path.read_text(encoding="utf-8"), tpl_once)
            run_prep("--check")

            # Existing custom smb2 max credits is preserved without duplication
            tpl_path.write_text(UPSTREAM_KSMBD_TEMPLATE + "\tsmb2 max credits = 256\n", encoding="utf-8")
            run_prep()
            custom_after = tpl_path.read_text(encoding="utf-8")
            self.assertEqual(len(re.findall(r"(?im)^\s*smb2 max credits\s*=", custom_after)), 1)
            self.assertIn("smb2 max credits = 256", custom_after)
            self.assertIn("smb2 max read = 1048576", custom_after)
            self.assertIn("smb2 max write = 1048576", custom_after)

            # Malformed template without [global] fails closed without modifying file
            bad_tpl = "netbios name = |NAME|\n"
            tpl_path.write_text(bad_tpl, encoding="utf-8")
            run_prep(ok=False)
            self.assertEqual(tpl_path.read_text(encoding="utf-8"), bad_tpl)


if __name__ == "__main__":
    unittest.main()
