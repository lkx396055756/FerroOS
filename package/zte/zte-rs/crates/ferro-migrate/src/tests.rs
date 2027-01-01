// SPDX-License-Identifier: GPL-2.0-only
//! Host unit, cross-version upgrade, idempotency, and fault-injection test suites
//! covering every scenario in `#1209` Sec 3.7 (zero root, `--root <tempdir>`).

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ferro_common::uci::UciPackage;

use crate::{preinit_mru, run_cli, run_phase, status, Phase, CURRENT_SCHEMA};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestRoot {
    dir: PathBuf,
}

impl TestRoot {
    fn new(tag: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-migrate-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("etc/init.d")).unwrap();
        fs::create_dir_all(dir.join("etc/rc.d")).unwrap();
        fs::create_dir_all(dir.join("etc/sysctl.d")).unwrap();
        fs::create_dir_all(dir.join("etc/apk/repositories.d")).unwrap();
        fs::create_dir_all(dir.join("tmp/sysinfo")).unwrap();
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.dir.join(rel.trim_start_matches('/'))
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
    }

    fn write_bytes(&self, rel: &str, bytes: &[u8]) {
        let p = self.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, bytes).unwrap();
    }

    fn write_exec(&self, rel: &str, content: &str) {
        self.write(rel, content);
        fs::set_permissions(self.join(rel), fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn mkdir(&self, rel: &str) {
        fs::create_dir_all(self.join(rel)).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.join(rel)).unwrap()
    }

    fn uci(&self, pkg: &str) -> UciPackage {
        UciPackage::load(&self.dir, pkg).unwrap()
    }

    fn add_init_service(&self, name: &str, start: u32, enabled: bool) {
        self.write_exec(
            &format!("/etc/init.d/{name}"),
            &format!("#!/bin/sh /etc/rc.common\nSTART={start:02}\n"),
        );
        if enabled {
            let link = self.join(&format!("/etc/rc.d/S{start:02}{name}"));
            let _ = fs::remove_file(&link);
            std::os::unix::fs::symlink(format!("../init.d/{name}"), link).unwrap();
        }
    }

    fn is_rc_enabled(&self, name: &str) -> bool {
        let Ok(entries) = fs::read_dir(self.join("/etc/rc.d")) else {
            return false;
        };
        entries.flatten().any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|f| f.len() == 3 + name.len() && f.starts_with('S') && &f[3..] == name)
        })
    }

    fn setup_board(&self, board: &str, mtd: &str, mem_total_kib: u64, cma_kib: u64, fw_ver: &str) {
        self.write("/tmp/sysinfo/board_name", &format!("{board}\n"));
        let compat = format!("{board}\0zte,zx279133\0");
        self.write_bytes("/proc/device-tree/compatible", compat.as_bytes());
        self.write("/proc/mtd", mtd);
        self.write(
            "/proc/meminfo",
            &format!("MemTotal:       {mem_total_kib} kB\nCmaTotal:       {cma_kib} kB\n"),
        );
        self.write("/etc/zwrt_version", &format!("{fw_ver}\n"));
    }

    fn setup_factory_mac(&self, mac: &str) {
        self.write(
            "/tmp/zte-pon-factory",
            &format!("factory_sn=ZTEG11223344\nfactory_mac={mac}\n"),
        );
    }

    fn setup_random_netdev(&self, dev: &str, la_mac: &str) {
        self.write(&format!("/sys/class/net/{dev}/type"), "1\n");
        self.write(&format!("/sys/class/net/{dev}/address"), &format!("{la_mac}\n"));
        self.mkdir(&format!("/sys/class/net/{dev}/device"));
    }

    fn setup_fresh_base_configs(&self) {
        self.write(
            "/etc/config/ferroos",
            "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n",
        );
        self.write(
            "/etc/config/system",
            "config system\n\toption hostname 'FerroOS'\n\toption timezone 'UTC'\n\toption zonename 'UTC'\n",
        );
        self.write(
            "/etc/config/network",
            "config interface 'loopback'\n\toption device 'lo'\n\toption proto 'static'\n\n\
             config globals 'globals'\n\toption ula_prefix 'fd00::/48'\n\n\
             config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\tlist ports 'lan2'\n\n\
             config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n\toption netmask '255.255.255.0'\n",
        );
        self.write(
            "/etc/config/firewall",
            "config defaults\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\n",
        );
        self.write(
            "/etc/config/dhcp",
            "config dnsmasq\n\toption domainneeded '1'\n\toption filter_aaaa '1'\n",
        );
        self.write(
            "/etc/config/cpufreq",
            "config settings\n\toption governor 'schedutil'\n\toption minfreq '500000'\n\toption maxfreq '1000000'\n",
        );
        // OpenWrt cpufreq section type is `cpufreq`
        self.write(
            "/etc/config/cpufreq",
            "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '500000'\n\toption maxfreq '1000000'\n",
        );
        self.write(
            "/etc/config/uhttpd",
            "config uhttpd 'main'\n\toption home '/www'\n\toption cgi_prefix '/cgi-bin'\n\tlist proxy_prefix '/api/v2=unix:/run/ferro/apid.sock'\n\n\
             config cert 'defaults'\n\toption commonname 'iStoreOS'\n",
        );
        self.write("/www/ferro/index.html", "<!doctype html>\n");
        self.add_init_service("uhttpd", 50, true);
        self.add_init_service("zram", 15, true);
        self.add_init_service("rpcd", 12, true);
        self.add_init_service("cron", 50, true);
        self.add_init_service("g100s-lowlat", 95, true);
    }

    fn setup_fresh_wifi_with_eht160(&self) {
        self.mkdir("/sys/class/ieee80211/phy0");
        self.write("/etc/modules.d/mt7996e", "mt7996e wed_enable=Y\n");
        self.write(
            "/etc/board.json",
            r#"{
  "model": { "id": "zte,g100s-17n3" },
  "network": {
    "lan": { "ports": ["lan1", "lan2", "lan3", "lan4"] },
    "wan": { "device": "pon" },
    "zx201_conduit": { "device": "eth0", "protocol": "none" }
  },
  "wlan": {
    "phy0": {
      "path": "pci0000:00/0000:00:00.0",
      "info": {
        "bands": {
          "5G": { "modes": ["HE80", "EHT80", "EHT160"] }
        }
      }
    }
  }
}"#,
        );
        self.write(
            "/etc/config/wireless",
            "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption path 'pci0000:00/0000:00:00.0'\n\toption band '2g'\n\toption channel '1'\n\toption htmode 'EHT40'\n\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ssid 'OpenWrt'\n\toption encryption 'none'\n\toption disabled '1'\n\n\
             config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption path 'pci0000:00/0000:00:00.0'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT80'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ssid 'OpenWrt'\n\toption encryption 'none'\n\toption disabled '1'\n",
        );
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

const MTD_UNIFIED_20: &str = "\
dev:    size   erasesize  name
mtd0: 00400000 00020000 \"uboot\"
mtd4: 00400000 00020000 \"parameter tags\"
mtd5: 01000000 00020000 \"kernel\"
mtd6: 1dc00000 00020000 \"ubi\"
";

const MTD_RESCUE_30: &str = "\
dev:    size   erasesize  name
mtd4: 00400000 00020000 \"parameter tags\"
mtd5: 01000000 00020000 \"rescue\"
mtd6: 1c000000 00020000 \"ubi\"
";

// ============================================================================
// Suite 1: Fresh G100S-17N3
// ============================================================================
#[test]
fn suite1_fresh_g100s_17n3() {
    let root = TestRoot::new("s1-g100s");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.setup_factory_mac("C4:70:0B:11:22:33");
    // Random kernel locally-administered MACs on netdevs MUST be ignored in favor of factory MAC!
    root.setup_random_netdev("pon", "02:de:ad:be:ef:01");
    root.setup_random_netdev("eth0", "02:de:ad:be:ef:02");
    root.setup_fresh_base_configs();
    root.setup_fresh_wifi_with_eht160();
    root.write(
        "/proc/device-tree/soc/ethernet@19000000/zte,companion-fttr",
        "ok",
    );
    root.write(
        "/etc/apk/repositories.d/distfeeds.list",
        "https://downloads.openwrt.org/releases/25.12/targets/zte/zx279133/packages.adb\n\
         https://downloads.openwrt.org/releases/25.12/packages/aarch64_generic/base/packages.adb\n",
    );

    let r_early = run_phase(root.path(), Phase::Early).expect("early phase");
    assert!(!r_early.is_upgrade);
    assert_eq!(r_early.end_schema, 2);

    let r_main = run_phase(root.path(), Phase::Main).expect("main phase");
    assert!(!r_main.is_upgrade);
    assert_eq!(r_main.end_schema, CURRENT_SCHEMA);
    assert_eq!(r_main.last_firmware, "6.0.0");
    assert_eq!(
        root.uci("dhcp").get_list("@dnsmasq[0]", "rebind_domain"),
        ["/cn.ntp.org.cn/"]
    );

    // LAN IP = 192.168.100.1, br-lan vlan_filtering = 0, fttr0 bridged
    let net = root.uci("network");
    assert_eq!(net.get("lan", "ipaddr"), Some("192.168.100.1"));
    assert_eq!(net.get("lan", "netmask"), Some("255.255.255.0"));
    assert_eq!(net.get("lan", "auto"), Some("1"));
    assert_eq!(net.get("@device[0]", "vlan_filtering"), Some("0"));
    assert!(net.get_list("@device[0]", "ports").contains(&"fttr0"));
    assert_eq!(net.get("globals", "packet_steering"), Some("0"));
    // DUID-LL MUST use factory MAC, NOT 02:de:ad:be:ef:01!
    assert_eq!(
        net.get("globals", "dhcp_default_duid"),
        Some("00030001c4700b112233")
    );

    // System compat_version=2.0, timezone/zonename, ZRAM=192
    let sys = root.uci("system");
    assert_eq!(sys.get("@system[0]", "compat_version"), Some("2.0"));
    assert_eq!(sys.get("@system[0]", "timezone"), Some("CST-8"));
    assert_eq!(sys.get("@system[0]", "zonename"), Some("Asia/Shanghai"));
    assert_eq!(sys.get("@system[0]", "zram_enabled"), Some("1"));
    assert_eq!(sys.get("@system[0]", "zram_size_mb"), Some("192"));
    assert_eq!(sys.get("@system[0]", "zram_comp_algo"), Some("lz4"));

    // Firewall offload + fullcone=2
    let fw = root.uci("firewall");
    assert_eq!(fw.get("@defaults[0]", "flow_offloading"), Some("1"));
    assert_eq!(fw.get("@defaults[0]", "flow_offloading_hw"), Some("1"));
    assert_eq!(fw.get("@defaults[0]", "fullcone"), Some("2"));

    // CPUFreq migrated once
    let cf = root.uci("cpufreq");
    assert_eq!(cf.get("@cpufreq[0]", "governor"), Some("performance"));
    assert_eq!(cf.get("@cpufreq[0]", "minfreq"), Some("500000"));
    assert_eq!(cf.get("@cpufreq[0]", "maxfreq"), Some("1200000"));

    // Wi-Fi fresh ZWRT + EHT160 + lowlat + uapsd=1 + mt7996e zte_mru=1
    let wifi = root.uci("wireless");
    assert_eq!(wifi.get("radio0", "country"), Some("CN"));
    assert_eq!(wifi.get("radio0", "htmode"), Some("EHT20"));
    assert_eq!(wifi.get("radio1", "country"), Some("CN"));
    assert_eq!(wifi.get("radio1", "htmode"), Some("EHT160"));
    assert_eq!(wifi.get("default_radio0", "ssid"), Some("FerroOS"));
    assert_eq!(wifi.get("default_radio1", "ssid"), Some("FerroOS"));
    assert_eq!(wifi.get("default_radio1", "disabled"), Some("0"));
    assert_eq!(wifi.get("default_radio1", "dtim_period"), None);
    assert_eq!(wifi.get("default_radio1", "uapsd"), Some("1"));
    assert_eq!(wifi.get("radio1", "tx_burst"), None);
    assert_eq!(wifi.get("radio1", "vht_txop_ps"), None);
    assert_eq!(wifi.get("radio1", "he_mu_edca_ac_be_ecwmin"), None);
    assert_eq!(sys.get("@system[0]", "g100s_wifi_clean_v602"), Some("1"));
    assert_eq!(
        sys.get("@system[0]", "g100s_wifi_mt7993_hygiene_v651"),
        Some("1")
    );
    for radio in ["radio0", "radio1"] {
        assert_eq!(wifi.get(radio, "he_twt_responder"), Some("0"));
        assert!(
            wifi.get_list(radio, "hostapd_options").is_empty(),
            "canonical he_twt_responder='0' must not emit duplicate hostapd_options on {radio}"
        );
        assert_eq!(wifi.get(radio, "mu_beamformer"), Some("0"));
        assert_eq!(wifi.get(radio, "he_mu_beamformer"), Some("0"));
        assert_eq!(wifi.get(radio, "eht_mu_beamformer"), Some("0"));
    }
    assert!(root.read("/etc/modules.d/mt7996e").contains("zte_mru=1"));

    // uhttpd configured & disabled in HTTP mode; rpcd disabled
    let uh = root.uci("uhttpd");
    assert_eq!(
        uh.get_list("main", "proxy_prefix"),
        vec![
            "/api=unix:/run/ferro/apid.sock",
            "/ubus=unix:/run/ferro/apid.sock",
        ]
    );
    assert_eq!(uh.get("defaults", "commonname"), Some("FerroOS"));
    assert!(!root.is_rc_enabled("uhttpd"));
    assert!(!root.is_rc_enabled("rpcd"));

    // Dynamic kmods feed URL matches /etc/zwrt_version (6.0.0, NOT v5.0.10!)
    let kmods = root.read("/etc/apk/repositories.d/g100s-kmods.list");
    assert!(kmods.contains("/kmods/v6.0.0/packages.adb"));
    assert!(!kmods.contains("v5.0.10"));
    let dist = root.read("/etc/apk/repositories.d/distfeeds.list");
    assert!(dist.contains("# https://downloads.openwrt.org/releases/25.12/targets/zte/zx279133/packages.adb (custom target built locally)"));

    // ferroos schema_version = 14
    let ferroos = root.uci("ferroos");
    assert_eq!(ferroos.get("migration", "schema_version"), Some("14"));
    assert_eq!(ferroos.get("migration", "last_firmware"), Some("6.0.0"));
    assert_eq!(ferroos.get("migration", "bootstrap_mode"), None);

    // Post-fresh-install guarantee: user later enables MLO & sets uapsd='0', then upgrades -> NEVER reverted!
    let mut w = root.uci("wireless");
    w.ensure_named_section("wifi-iface", "zte_wifi7_mlo");
    w.set("zte_wifi7_mlo", "zte_owner", "zte-wifi7-v2");
    w.set("zte_wifi7_mlo", "uapsd", "0");
    w.save_if_dirty().unwrap();
    root.write("/etc/zwrt_version", "6.0.1\n");
    run_phase(root.path(), Phase::Early).unwrap();
    run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(root.uci("wireless").get("zte_wifi7_mlo", "uapsd"), Some("0"));
}

// ============================================================================
// Suite 2: Fresh G100P-17N6, G100P-17N3-256M, and zte,zxen-g100s-17n3 alias parity
// ============================================================================
#[test]
fn suite2_fresh_g100p_17n6_and_256m_and_zxen_alias() {
    // 2a. G100P-17N6 with 1 GiB non-CMA RAM -> lan=192.168.1.1, compat=2.0, zram=256
    let n6 = TestRoot::new("s2-17n6");
    n6.setup_board("zte,g100p-17n6", MTD_UNIFIED_20, 1_048_576, 131_072, "6.0.0");
    n6.setup_factory_mac("a0:b1:c2:11:22:33");
    n6.setup_fresh_base_configs();
    run_phase(n6.path(), Phase::Early).unwrap();
    run_phase(n6.path(), Phase::Main).unwrap();
    assert_eq!(n6.uci("network").get("lan", "ipaddr"), Some("192.168.1.1"));
    assert_eq!(n6.uci("system").get("@system[0]", "compat_version"), Some("2.0"));
    assert_eq!(n6.uci("system").get("@system[0]", "zram_size_mb"), Some("256"));

    // 2b. G100P-17N6 with 2 GiB non-CMA RAM + rescue layout -> compat=3.0, zram=512
    let n6_2g = TestRoot::new("s2-17n6-2g");
    n6_2g.setup_board("zte,g100p-17n6", MTD_RESCUE_30, 2_097_152, 131_072, "6.0.0");
    n6_2g.setup_fresh_base_configs();
    run_phase(n6_2g.path(), Phase::Early).unwrap();
    run_phase(n6_2g.path(), Phase::Main).unwrap();
    assert_eq!(n6_2g.uci("system").get("@system[0]", "compat_version"), Some("3.0"));
    assert_eq!(n6_2g.uci("system").get("@system[0]", "zram_size_mb"), Some("512"));

    // 2c. G100P-17N3-256M -> lan=192.168.1.1, compat=1.0, zram=192
    let p256 = TestRoot::new("s2-256m");
    p256.setup_board("zte,g100p-17n3-256m", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    p256.setup_fresh_base_configs();
    run_phase(p256.path(), Phase::Early).unwrap();
    run_phase(p256.path(), Phase::Main).unwrap();
    assert_eq!(p256.uci("network").get("lan", "ipaddr"), Some("192.168.1.1"));
    assert_eq!(p256.uci("system").get("@system[0]", "compat_version"), Some("1.0"));
    assert_eq!(p256.uci("system").get("@system[0]", "zram_size_mb"), Some("192"));

    // 2d. zte,zxen-g100s-17n3 alias parity (LAN=192.168.100.1, compat=2.0, zx201_conduit, kmods)
    let zxen = TestRoot::new("s2-zxen");
    zxen.setup_board("zte,zxen-g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    zxen.setup_fresh_base_configs();
    zxen.write("/proc/device-tree/soc/ethernet@19000000/zte,companion-lan", "1");
    zxen.write("/proc/device-tree/soc/ethernet@19000000/label", "eth0\0");
    zxen.write("/proc/device-tree/soc/ethernet@19000000/status", "okay\0");
    zxen.write(
        "/etc/board.json",
        r#"{
  "model": { "id": "zte,zxen-g100s-17n3" },
  "network": {
    "lan": { "ports": ["lan1", "lan2"] },
    "wan": { "device": "pon" },
    "zx201_conduit": { "device": "eth0", "protocol": "none" }
  }
}"#,
    );
    run_phase(zxen.path(), Phase::Early).unwrap();
    run_phase(zxen.path(), Phase::Main).unwrap();
    let net = zxen.uci("network");
    assert_eq!(net.get("lan", "ipaddr"), Some("192.168.100.1"));
    assert_eq!(net.get("zx201_conduit", "proto"), Some("none"));
    assert_eq!(net.get("zx201_conduit", "device"), Some("eth0"));
    assert_eq!(zxen.uci("system").get("@system[0]", "compat_version"), Some("2.0"));
    assert!(zxen
        .read("/etc/apk/repositories.d/g100s-kmods.list")
        .contains("/kmods/v6.0.0/packages.adb"));
}

// ============================================================================
// Suite 3: v4.0.x -> v6.0 Upgrade
// ============================================================================
#[test]
fn suite3_v40x_to_v60_upgrade() {
    let root = TestRoot::new("s3-v40x");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.setup_factory_mac("c4:70:0b:aa:bb:cc");
    root.write("/tmp/zwrt-config-restored", "ok\n");
    root.write(
        "/etc/config/ferroos",
        "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n",
    );
    // Custom timezone='UTC' WITHOUT sr1010_defaults or zte_onu_net_init
    root.write(
        "/etc/config/system",
        "config system\n\toption hostname 'MyRouter'\n\toption timezone 'UTC'\n\toption zonename 'UTC'\n\n\
         config led 'led_lan1'\n\toption name 'LAN1'\n\toption sysfs 'green:lan1'\n\toption trigger 'netdev'\n\toption dev 'lan1'\n\toption mode 'link tx rx'\n\n\
         config led 'led_custom'\n\toption name 'Custom'\n\toption sysfs 'amber:status'\n\toption trigger 'heartbeat'\n",
    );
    root.mkdir("/sys/class/leds/blue:lan1");
    // Custom LAN IP 192.168.10.1 WITHOUT zte_onu_net_init + legacy PON MAC mirror + broken WAN proto
    root.write(
        "/etc/config/network",
        "config globals 'globals'\n\toption dhcp_default_duid '00040123456789abcdef0123456789abcdef'\n\n\
         config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\n\
         config device 'dev_pon'\n\toption name 'pon'\n\toption macaddr '00:11:22:33:44:55'\n\n\
         config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n\toption netmask '255.255.255.0'\n\n\
         config interface 'wan'\n\toption device 'pon'\n\toption username 'isp_user'\n",
    );
    // Legacy /etc/config/zte-pon + pon.omci split section + existing non-empty pon.main.loid
    root.write(
        "/etc/config/zte-pon",
        "config pon 'pon'\n\toption sn 'ZTEG99887766'\n\toption loid 'LEGACY_SHOULD_NOT_OVERWRITE'\n\toption loid_password 'secret_pw'\n",
    );
    root.write(
        "/etc/config/pon",
        "config pon 'main'\n\toption loid 'EXISTING_LOID'\n\toption device 'line0'\n\n\
         config omci 'omci'\n\toption regid 'REGID123'\n\toption vendor_id 'HWTC'\n",
    );
    // Legacy zte_mesh with ALREADY configured zmesh (must NOT clobber zmesh!)
    root.write(
        "/etc/config/zte_mesh",
        "config zte_mesh 'global'\n\toption enabled '0'\n\toption ssid 'OLD_MESH'\n\toption passphrase 'oldpass'\n",
    );
    root.write(
        "/etc/config/zmesh",
        "config zmesh 'global'\n\toption enabled '1'\n\toption ssid 'MyLiveMesh'\n\toption passphrase 'livepass'\n",
    );
    // Legacy dead OTA mirror
    root.write(
        "/etc/config/zte_ota",
        "config zte_ota 'main'\n\toption enabled '1'\n\toption mirror_prefix 'https://ghfast.top/'\n",
    );
    // Firewall: fullcone='1', flow_offloading='0', legacy docker_nat (no dockerd)
    root.write(
        "/etc/config/firewall",
        "config defaults\n\toption flow_offloading '0'\n\toption fullcone '1'\n\n\
         config nat 'docker_nat'\n\toption name 'DockerNAT'\n\toption src_ip '172.16.0.0/12'\n\toption extra '-j MASQ'\n",
    );
    // Single-band 5G AP with old uapsd='0' (no v507 sentinel -> should migrate ONCE to '1')
    root.mkdir("/sys/class/ieee80211/phy0");
    root.write(
        "/etc/config/wireless",
        "config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n\toption channel '36'\n\toption country 'CN'\n\n\
         config wifi-iface 'ap5g'\n\toption device 'radio1'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ssid 'MyHome5G'\n\toption key '12345678'\n\toption uapsd '0'\n",
    );
    // mcode_intel.bin shadow test (#1208 P1-9): ROM-identical -> pruned from sysupgrade.conf
    root.write("/rom/etc/firmware/zte/zx279133/mcode_intel.bin", "ROM_MCODE_V6");
    root.write("/etc/firmware/zte/zx279133/mcode_intel.bin", "ROM_MCODE_V6");
    root.write(
        "/etc/sysupgrade.conf",
        "/etc/firmware/zte/zx279133/mcode_intel.bin\n/usr/sbin/ipsec-gw-update\n/etc/custom-keep\n",
    );
    // Shadowed ipsec-gw-update
    root.write_exec(
        "/rom/usr/sbin/ipsec-gw-update",
        "#!/bin/sh\n# cn-domains-compact.list v6\n",
    );
    root.write_exec("/usr/sbin/ipsec-gw-update", "#!/bin/sh\n# old legacy\n");
    // Legacy /etc/rc.local 2-line mt7996e IRQ stanza
    root.write_exec(
        "/etc/rc.local",
        "#!/bin/sh\n\
         MT_IRQ=$(awk -F: '/mt7996e/{gsub(/ /,\"\",$1); print $1; exit}' /proc/interrupts)\n\
         [ -n \"$MT_IRQ\" ] && [ -w \"/proc/irq/$MT_IRQ/smp_affinity\" ] && echo 2 > \"/proc/irq/$MT_IRQ/smp_affinity\" 2>/dev/null || true\n\
         # keep user line\n\
         exit 0\n",
    );

    run_phase(root.path(), Phase::Early).unwrap();
    run_phase(root.path(), Phase::Main).unwrap();

    // Custom LAN IP & timezone strictly preserved
    let net = root.uci("network");
    assert_eq!(net.get("lan", "ipaddr"), Some("192.168.10.1"));
    assert_eq!(net.get("wan", "proto"), Some("pppoe"));
    assert_eq!(net.get("dev_pon", "macaddr"), None); // retired after pon commit!
    assert_eq!(
        net.get("globals", "dhcp_default_duid"),
        Some("00030001c4700baabbcc")
    );

    let sys = root.uci("system");
    assert_eq!(sys.get("@system[0]", "timezone"), Some("UTC"));
    assert_eq!(sys.get("@system[0]", "zonename"), Some("UTC"));
    // Stale green:lan1 pruned, live blue:lan1 added, custom LED preserved
    assert!(sys.section_by_name("led_custom").is_some());
    assert_eq!(sys.get("led_lan1", "sysfs"), Some("blue:lan1"));

    // PON legacy migrated losslessly, existing loid NOT overwritten, zte-pon unlinked
    assert!(!root.join("/etc/config/zte-pon").exists());
    let pon = root.uci("pon");
    assert_eq!(pon.get("main", "loid"), Some("EXISTING_LOID"));
    assert_eq!(pon.get("main", "serial_number"), Some("ZTEG99887766"));
    assert_eq!(pon.get("main", "loid_password"), Some("secret_pw"));
    assert_eq!(pon.get("main", "registration_id"), Some("REGID123"));
    assert_eq!(pon.get("main", "vendor_id"), Some("HWTC"));
    assert_eq!(pon.get("main", "macaddr"), Some("00:11:22:33:44:55"));
    assert_eq!(pon.get("main", "device"), Some("pon"));
    assert!(pon.section_by_name("omci").is_none());

    // Configured zmesh strictly NOT clobbered
    let zm = root.uci("zmesh");
    assert_eq!(zm.get("global", "enabled"), Some("1"));
    assert_eq!(zm.get("global", "ssid"), Some("MyLiveMesh"));
    assert_eq!(zm.get("global", "passphrase"), Some("livepass"));
    assert_eq!(zm.get("global", "_migrated_zte_mesh"), Some("1"));

    // OTA mirror migrated; docker_nat pruned; fullcone='1' & flow_offloading='0' preserved
    assert_eq!(
        root.uci("zte_ota").get("main", "mirror_prefix"),
        Some("https://ota.heroicus.cn/")
    );
    let fw = root.uci("firewall");
    assert!(fw.section_by_name("docker_nat").is_none());
    assert_eq!(fw.get("@defaults[0]", "fullcone"), Some("1"));
    assert_eq!(fw.get("@defaults[0]", "flow_offloading"), Some("0"));

    // Single-band 5G AP uapsd migrated 0 -> 1 once
    assert_eq!(root.uci("wireless").get("ap5g", "uapsd"), Some("1"));
    assert_eq!(root.uci("wireless").get("ap5g", "ssid"), Some("MyHome5G"));

    // R5 checks: mcode_intel.bin & ipsec-gw-update pruned from sysupgrade.conf, /etc/ferro & custom kept
    let sysup = root.read("/etc/sysupgrade.conf");
    assert!(!sysup.contains("mcode_intel.bin"));
    assert!(!sysup.contains("/usr/sbin/ipsec-gw-update"));
    assert!(sysup.contains("/etc/custom-keep"));
    assert!(sysup.contains("/etc/ferro"));
    assert!(root
        .read("/usr/sbin/ipsec-gw-update")
        .contains("cn-domains-compact.list v6"));
    assert!(root
        .read("/etc/ipsec-gw/ipsec-gw-update.legacy.bak")
        .contains("old legacy"));
    let rc_local = root.read("/etc/rc.local");
    assert!(!rc_local.contains("MT_IRQ="));
    assert!(rc_local.contains("# keep user line"));

    // Also test untouched default zmesh receives zte_mesh migration with deduplicated acl_mac
    let zm_root = TestRoot::new("s3-zmesh-dedup");
    zm_root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    zm_root.write(
        "/etc/config/zte_mesh",
        "config zte_mesh 'global'\n\toption enabled '1'\n\toption role 'main'\n\toption arch_mode 'zwrt_hybrid'\n\toption ssid 'LegacyHome'\n\toption key 'secret99'\n\tlist acl_mac 'aa:bb:cc:dd:ee:01'\n\tlist acl_mac 'aa:bb:cc:dd:ee:01'\n\tlist acl_mac 'aa:bb:cc:dd:ee:02'\n",
    );
    zm_root.write(
        "/etc/config/zmesh",
        "config zmesh 'global'\n\toption enabled '0'\n\toption role 'controller'\n\toption ssid 'ZMesh'\n\toption passphrase ''\n",
    );
    run_phase(zm_root.path(), Phase::Main).unwrap();
    let zm2 = zm_root.uci("zmesh");
    assert_eq!(zm2.get("global", "enabled"), Some("1"));
    assert_eq!(zm2.get("global", "role"), Some("controller"));
    assert_eq!(zm2.get("global", "arch_mode"), Some("zmesh_hybrid"));
    assert_eq!(zm2.get("global", "ssid"), Some("LegacyHome"));
    assert_eq!(zm2.get("global", "passphrase"), Some("secret99"));
    assert_eq!(
        zm2.get_list("global", "acl_mac"),
        vec!["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"]
    );
}

// ============================================================================
// Suite 4: v5.0.4–v5.0.6 -> v6.0 Upgrade
// ============================================================================
#[test]
fn suite4_v504_v506_to_v60_upgrade() {
    let root = TestRoot::new("s4-v506");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.write("/tmp/zwrt-config-restored", "ok\n");
    root.write(
        "/etc/config/system",
        "config system\n\toption zte_onu_net_init '1'\n\toption g100s_wifi_mesh_init '1'\n\toption g100s_wifi_lowlat_v213 '1'\n\toption g100s_idle_svc_init '1'\n",
    );
    root.write(
        "/etc/config/network",
        "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.100.1'\n\n\
         config interface 'wan_bridge'\n\toption l2br_untagged '0'\n",
    );
    root.write(
        "/etc/config/zte_fttr",
        "config global 'global'\n\toption enabled '1'\n\toption auto_bridge '0'\n",
    );
    root.write(
        "/etc/config/zmesh",
        "config zmesh 'global'\n\toption enabled '1'\n\toption ssid 'UserMesh'\n",
    );
    root.write(
        "/etc/config/pon",
        "config pon 'main'\n\toption serial_number 'ZTEG55667788'\n\toption loid 'MYLOID'\n\toption loid_password 'MYPW'\n\toption macaddr '00:aa:bb:cc:dd:ee'\n",
    );
    root.write("/etc/ferro/apps.json", "{\"mihomo\":true}\n");
    root.write("/etc/mihomo/config.yaml", "mixed-port: 7890\n");
    root.write("/etc/lucky/lucky.conf", "port=16601\n");
    root.write("/etc/ipsec-gw/ipsec_gw.nft", "# user nft\n");
    root.mkdir("/sys/class/ieee80211/phy0");
    root.write(
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '2g'\n\n\
         config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n\n\
         config wifi-iface 'zte_wifi7_mlo'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mode 'ap'\n\toption mlo '1'\n\toption zte_owner 'zte-wifi7-v2'\n\toption ssid 'MyMLO'\n\toption uapsd '0'\n\n\
         config wifi-iface 'guest_5g'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'Guest5G'\n\toption uapsd '0'\n",
    );
    // Mock zte-wifi7 helper that validates & upgrades zte_wifi7_mlo.uapsd -> 1
    root.write_exec(
        "/usr/sbin/zte-wifi7",
        "#!/bin/sh\n\
         if [ \"$1\" = \"migrate-lowlat\" ]; then\n\
             sed -i.bak \"s/option uapsd '0'/option uapsd '1'/\" \"$ZTE_SYSROOT/etc/config/wireless\" && rm -f \"$ZTE_SYSROOT/etc/config/wireless.bak\"\n\
             printf '{\"ok\":true}\\n'\n\
             exit 0\n\
         fi\n\
         exit 1\n",
    );

    run_phase(root.path(), Phase::Early).unwrap();
    let rep = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep.end_schema, CURRENT_SCHEMA);
    assert!(rep.warnings.is_empty());

    // Both managed MLO and single-band 5G migrated ONCE to uapsd='1'
    let w = root.uci("wireless");
    assert_eq!(w.get("zte_wifi7_mlo", "uapsd"), Some("1"));
    assert_eq!(w.get("guest_5g", "uapsd"), Some("1"));

    // All user configs strictly untouched!
    assert_eq!(root.uci("zte_fttr").get("global", "enabled"), Some("1"));
    assert_eq!(root.uci("zmesh").get("global", "enabled"), Some("1"));
    assert_eq!(
        root.uci("network").get("wan_bridge", "l2br_untagged"),
        Some("0")
    );
    let pon = root.uci("pon");
    assert_eq!(pon.get("main", "serial_number"), Some("ZTEG55667788"));
    assert_eq!(pon.get("main", "loid"), Some("MYLOID"));
    assert_eq!(pon.get("main", "loid_password"), Some("MYPW"));
    assert_eq!(pon.get("main", "macaddr"), Some("00:aa:bb:cc:dd:ee"));
    assert_eq!(root.read("/etc/ferro/apps.json"), "{\"mihomo\":true}\n");
    assert_eq!(root.read("/etc/mihomo/config.yaml"), "mixed-port: 7890\n");
    assert_eq!(root.read("/etc/lucky/lucky.conf"), "port=16601\n");
    assert_eq!(root.read("/etc/ipsec-gw/ipsec_gw.nft"), "# user nft\n");
}

// ============================================================================
// Suite 5: v5.0.7–v5.0.10 -> v6.0 Upgrade (Post-migration user revert guard)
// ============================================================================
#[test]
fn suite5_v507_v5010_user_revert_guard() {
    let root = TestRoot::new("s5-v5010");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.setup_factory_mac("c4:70:0b:55:66:77");
    root.write("/tmp/zwrt-config-restored", "ok\n");
    root.write(
        "/etc/config/system",
        "config system\n\toption zte_onu_net_init '1'\n\toption g100s_wifi_mesh_init '1'\n\toption g100s_wifi_lowlat_v213 '1'\n\toption g100s_wifi_uapsd_v507 '1'\n\toption ferro402_mem_slim_migrated '1'\n\toption ferro402_plugins_ondemand_migrated '1'\n\toption g100s_idle_svc_init '1'\n",
    );
    // User explicitly turned off uapsd='0' on zte_wifi7_mlo AFTER v5.0.7!
    root.mkdir("/sys/class/ieee80211/phy0");
    root.write(
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption band '2g'\n\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\n\
         config wifi-iface 'zte_wifi7_mlo'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mode 'ap'\n\toption mlo '1'\n\toption zte_owner 'zte-wifi7-v2'\n\toption uapsd '0'\n",
    );
    // Even if a mock zte-wifi7 existed, S14 MUST NOT even invoke it!
    root.write_exec(
        "/usr/sbin/zte-wifi7",
        "#!/bin/sh\necho 'MUST NOT BE CALLED' >&2\nexit 99\n",
    );
    // User reverted CPUFreq to schedutil via ferro-apid (ONLY zwrt_gov_migrated='1', NO ferro40_gov_migrated!)
    // Legacy minfreq '688128' under schedutil migrates cleanly to the 500 MHz idle floor.
    root.write(
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '688128'\n\toption maxfreq '1200000'\n\toption zwrt_gov_migrated '1'\n",
    );
    // User raised dnsmasq cachesize='4096' while IPsec-GW is enabled in compact mode
    root.write("/etc/ipsec-gw/enabled", "1\n");
    root.write(
        "/etc/config/ipsec_gw",
        "config ipsec_gw 'main'\n\toption enabled '1'\n\toption dns_mode 'compact'\n",
    );
    root.write(
        "/etc/config/dhcp",
        "config dnsmasq\n\toption cachesize '4096'\n",
    );
    // User explicitly set fullcone='0'
    root.write(
        "/etc/config/firewall",
        "config defaults\n\toption fullcone '0'\n\toption flow_offloading '0'\n",
    );
    // User explicitly disabled cron and g100s-lowlat (no S* links + listed in 10_disable_services)
    root.add_init_service("cron", 50, false);
    root.add_init_service("g100s-lowlat", 95, false);
    root.write(
        "/etc/uci-defaults/10_disable_services",
        "/etc/init.d/cron disable\n/etc/init.d/g100s-lowlat disable\n",
    );

    run_phase(root.path(), Phase::Early).unwrap();
    let rep = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep.end_schema, CURRENT_SCHEMA);
    assert!(rep.warnings.is_empty());

    assert_eq!(root.uci("wireless").get("zte_wifi7_mlo", "uapsd"), Some("0"));
    assert_eq!(root.uci("cpufreq").get("@cpufreq[0]", "governor"), Some("schedutil"));
    assert_eq!(root.uci("cpufreq").get("@cpufreq[0]", "minfreq"), Some("500000"));
    assert_eq!(root.uci("dhcp").get("@dnsmasq[0]", "cachesize"), Some("4096"));
    assert_eq!(root.uci("firewall").get("@defaults[0]", "fullcone"), Some("0"));
    assert!(!root.is_rc_enabled("cron"));
    assert!(!root.is_rc_enabled("g100s-lowlat"));
    // Crontab entry still installed (seeded from factory MAC) without re-enabling cron
    assert!(root
        .read("/etc/crontabs/root")
        .contains("/usr/sbin/zte-ota check --background"));

    // Also verify fullcone='1' is preserved
    let root_fc1 = TestRoot::new("s5-fc1");
    root_fc1.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root_fc1.write(
        "/etc/config/firewall",
        "config defaults\n\toption fullcone '1'\n",
    );
    run_phase(root_fc1.path(), Phase::Main).unwrap();
    assert_eq!(
        root_fc1.uci("firewall").get("@defaults[0]", "fullcone"),
        Some("1")
    );
}

// ============================================================================
// Suite 6: v6.0 -> v6.0 Idempotency (ZERO config mutations on pass 2)
// ============================================================================
#[test]
fn suite6_v60_idempotency_zero_mutations_pass2() {
    let root = TestRoot::new("s6-idem");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.setup_factory_mac("c4:70:0b:11:22:33");
    root.setup_fresh_base_configs();
    root.setup_fresh_wifi_with_eht160();

    // Pass 1
    run_phase(root.path(), Phase::Early).unwrap();
    let p1 = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(p1.end_schema, CURRENT_SCHEMA);

    let snapshot = |base: &Path| -> BTreeMap<PathBuf, (u64, Vec<u8>)> {
        let mut map = BTreeMap::new();
        fn walk(dir: &Path, root: &Path, out: &mut BTreeMap<PathBuf, (u64, Vec<u8>)>) {
            let Ok(entries) = fs::read_dir(dir) else { return };
            for ent in entries.flatten() {
                let p = ent.path();
                let Ok(meta) = fs::symlink_metadata(&p) else { continue };
                if meta.is_dir() {
                    walk(&p, root, out);
                } else if meta.is_file() {
                    let rel = p.strip_prefix(root).unwrap().to_path_buf();
                    let bytes = fs::read(&p).unwrap();
                    out.insert(rel, (meta.ino(), bytes));
                }
            }
        }
        walk(&base.join("etc"), base, &mut map);
        map
    };

    let before = snapshot(root.path());

    // Pass 2 (same v6.0 -> v6.0)
    let p2_early = run_phase(root.path(), Phase::Early).unwrap();
    let p2_main = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(p2_early.start_schema, CURRENT_SCHEMA);
    assert_eq!(p2_early.end_schema, CURRENT_SCHEMA);
    assert_eq!(p2_main.start_schema, CURRENT_SCHEMA);
    assert_eq!(p2_main.end_schema, CURRENT_SCHEMA);

    let after = snapshot(root.path());
    // Both contents AND inode numbers must match 1:1 (proving ZERO files were rewritten!)
    assert_eq!(before, after, "Pass 2 MUST NOT rewrite any file under /etc");

    // Verify status CLI & JSON API
    let st = status(root.path()).unwrap();
    assert!(st.up_to_date);
    assert_eq!(st.schema_version, CURRENT_SCHEMA);
    assert_eq!(st.last_firmware, "6.0.0");
    let rc = run_cli(&[
        "ferro-migrate".to_string(),
        "status".to_string(),
        "--root".to_string(),
        root.path().to_string_lossy().into_owned(),
    ]);
    assert_eq!(rc, 0);
}

// ============================================================================
// Suite 7: Fault-Injection / Resilience (all 5 subtests a–e)
// ============================================================================
#[test]
fn suite7a_ttyd_missing_or_modified_never_aborts_kmods_or_sysupgrade_conf() {
    // Missing /etc/init.d/ttyd & unrecognized /etc/init.d/ttyd must NOT block R4/R5/schema 14!
    let root = TestRoot::new("s7a-ttyd-bad");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.setup_fresh_base_configs();
    root.write_exec(
        "/etc/init.d/ttyd",
        "#!/bin/sh /etc/rc.common\n# modified upstream ttyd without expected lookup block\n",
    );

    let rep = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep.end_schema, CURRENT_SCHEMA);
    assert!(
        rep.warnings.iter().any(|w| w.contains("R8 warning")),
        "expected non-fatal R8 warning, got: {:?}",
        rep.warnings
    );
    assert!(root
        .read("/etc/apk/repositories.d/g100s-kmods.list")
        .contains("/kmods/v6.0.0/packages.adb"));
    assert!(root.read("/etc/sysupgrade.conf").contains("/etc/ferro"));
    // Unrecognized ttyd must NOT be quarantined/deleted
    assert!(root.join("/etc/init.d/ttyd").is_file());

    // Conversely, a standard unpatched /etc/init.d/ttyd IS patched cleanly
    let ok_root = TestRoot::new("s7a-ttyd-ok");
    ok_root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    ok_root.setup_fresh_base_configs();
    ok_root.write("/etc/config/ttyd", "config ttyd\n\toption command '/bin/login'\n");
    ok_root.write_exec("/usr/libexec/zwrt-ttyd-reload", "#!/bin/sh\nexit 0\n");
    ok_root.write_exec(
        "/etc/init.d/ttyd",
        "#!/bin/sh /etc/rc.common\n\
         validate_section() {\n\
         \t[ \"${interface::1}\" = @ ] && {\n\
         \t\tinterface=$(\n\
         \t\t\t. /lib/functions/network.sh\n\
         \t\t\tnetwork_get_device device \"${interface:1}\"\n\
         \t\t\techo -n \"$device\"\n\
         \t\t)\n\
         \t}\n\
         }\n",
    );
    let rep_ok = run_phase(ok_root.path(), Phase::Main).unwrap();
    assert!(rep_ok.warnings.is_empty());
    let patched = ok_root.read("/etc/init.d/ttyd");
    assert!(patched.contains("[ -n \"$interface\" ] || return 1"));
    assert!(patched.contains("/usr/libexec/zwrt-ttyd-reload check || exit 1"));
    assert_eq!(
        ok_root.uci("ucitrack").get("@ttyd[0]", "exec"),
        Some("/usr/libexec/zwrt-ttyd-reload")
    );
}

#[test]
fn suite7b_no_wifi_phy_never_boot_loops() {
    let root = TestRoot::new("s7b-nophy");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.setup_fresh_base_configs();
    // Deliberately NO /sys/class/ieee80211/phy* and NO /etc/config/wireless!

    let rc_early = run_cli(&[
        "ferro-migrate".to_string(),
        "run".to_string(),
        "--phase".to_string(),
        "early".to_string(),
        "--root".to_string(),
        root.path().to_string_lossy().into_owned(),
    ]);
    let rc_main = run_cli(&[
        "ferro-migrate".to_string(),
        "run".to_string(),
        "--phase".to_string(),
        "main".to_string(),
        "--root".to_string(),
        root.path().to_string_lossy().into_owned(),
    ]);
    assert_eq!(rc_early, 0);
    assert_eq!(rc_main, 0);
    assert_eq!(
        root.uci("ferroos").get("migration", "schema_version"),
        Some("14")
    );
}

#[test]
fn suite7c_pon_commit_failure_preserves_legacy_zte_pon() {
    let root = TestRoot::new("s7c-pon-fail");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.write(
        "/etc/config/zte-pon",
        "config pon 'pon'\n\toption sn 'ZTEGDEAD1234'\n\toption loid 'CRITICAL_LOID'\n\toption loid_password 'CRITICAL_PW'\n",
    );
    // Inject commit failure: make /etc/config/pon a directory so rename onto it fails (EISDIR)!
    root.mkdir("/etc/config/pon");

    let res = run_phase(root.path(), Phase::Early);
    assert!(res.is_err(), "expected S01 commit error when /etc/config/pon is a dir");
    // CRITICAL: /etc/config/zte-pon MUST STILL EXIST intact!
    assert!(root.join("/etc/config/zte-pon").is_file());
    assert!(root
        .read("/etc/config/zte-pon")
        .contains("CRITICAL_LOID"));
    // schema_version MUST NOT have advanced past 0
    assert_eq!(status(root.path()).unwrap().schema_version, 0);
}

#[test]
fn suite7d_tampered_mlo_backup_digest_warns_and_advances_s14_no_boot_loop() {
    let root = TestRoot::new("s7d-mlo-tamper");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.write("/tmp/zwrt-config-restored", "ok\n");
    root.write(
        "/etc/config/system",
        "config system\n\toption g100s_wifi_mesh_init '1'\n\toption g100s_wifi_lowlat_v213 '1'\n",
    );
    root.mkdir("/sys/class/ieee80211/phy0");
    root.write(
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption band '2g'\n\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\n\
         config wifi-iface 'zte_wifi7_mlo'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mode 'ap'\n\toption mlo '1'\n\toption zte_owner 'zte-wifi7-v2'\n\toption uapsd '0'\n",
    );
    // Simulate tampered backup digest rejection by zte-wifi7 migrate-lowlat
    root.write_exec(
        "/usr/sbin/zte-wifi7",
        "#!/bin/sh\nprintf '{\"ok\":false,\"error\":\"托管热点或恢复快照不匹配，未更改配置\"}\\n'\nexit 0\n",
    );

    let rep = run_phase(root.path(), Phase::Main).expect("S14 must advance cleanly without failing");
    assert_eq!(rep.end_schema, CURRENT_SCHEMA);
    assert!(
        rep.warnings.iter().any(|w| w.contains("S14 warning")),
        "expected S14 warning on tampered digest, got: {:?}",
        rep.warnings
    );
    // Tampered MLO config untouched, and pass 2 produces zero warnings / zero retry loop
    assert_eq!(root.uci("wireless").get("zte_wifi7_mlo", "uapsd"), Some("0"));
    let rep2 = run_phase(root.path(), Phase::Main).unwrap();
    assert!(rep2.warnings.is_empty());
}

#[test]
fn suite7e_preinit_mru_preserves_explicit_zero_and_patches_missing() {
    // 1. Explicit zte_mru=0 MUST be preserved
    let r_zero = TestRoot::new("s7e-mru-zero");
    r_zero.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r_zero.write("/etc/modules.d/mt7996e", "mt7996e wed_enable=Y zte_mru=0\n");
    assert!(!preinit_mru(r_zero.path()).unwrap());
    assert_eq!(
        r_zero.read("/etc/modules.d/mt7996e"),
        "mt7996e wed_enable=Y zte_mru=0\n"
    );

    // 2. Absent zte_mru= IS patched cleanly, preserving inline comment
    let r_add = TestRoot::new("s7e-mru-add");
    r_add.setup_board("zte,zxen-g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r_add.write("/etc/modules.d/mt7996e", "mt7996e wed_enable=Y # keep comment\n");
    assert!(preinit_mru(r_add.path()).unwrap());
    assert_eq!(
        r_add.read("/etc/modules.d/mt7996e"),
        "mt7996e wed_enable=Y zte_mru=1 # keep comment\n"
    );
    // Second invocation is an idempotent no-op
    assert!(!preinit_mru(r_add.path()).unwrap());
}

// ============================================================================
// Additional Edge-Case & Regression Guards
// ============================================================================
#[test]
fn extra_edge_cases_lan_dhcp_random_la_mac_usteer_ipsec_kmods_uhttpd_mcode() {
    // 1. AP-mode lan.proto='dhcp' is NEVER overwritten; random LA netdev MAC NEVER frozen into DUID-LL
    let r1 = TestRoot::new("extra-ap-la");
    r1.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    // Only locally-administered random netdev MAC (bit 0x02 set), no factory MAC, no board.json
    r1.setup_random_netdev("pon", "02:aa:bb:cc:dd:ee");
    r1.write(
        "/etc/config/network",
        "config globals 'globals'\n\n\
         config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'dhcp'\n",
    );
    run_phase(r1.path(), Phase::Early).unwrap();
    run_phase(r1.path(), Phase::Main).unwrap();
    let net1 = r1.uci("network");
    assert_eq!(net1.get("lan", "proto"), Some("dhcp"));
    assert_eq!(net1.get("lan", "ipaddr"), None);
    assert_eq!(net1.get("globals", "dhcp_default_duid"), None);

    // 2. S07 usteer template recognition (differs from /rom) + mwan3 + upnpd + custom conntrack
    let r2 = TestRoot::new("extra-s07");
    r2.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r2.add_init_service("usteer", 50, true);
    r2.write("/rom/etc/config/usteer", "config usteer\n\toption network 'lan'\n");
    // Simulated v3.x/v4.0.1 usteer previously written by 96-g100s-wifi-mesh (differs from /rom!)
    r2.write(
        "/etc/config/usteer",
        "config usteer\n\toption enabled '1'\n\toption network 'lan'\n\toption syslog '1'\n\toption debug_level '1'\n\toption local_mode '0'\n\toption roam_scan_snr '0'\n\toption band_steering_interval '120000'\n",
    );
    r2.write("/rom/etc/config/mwan3", "config interface 'wan'\n\toption enabled '1'\n");
    r2.write("/etc/config/mwan3", "config interface 'wan'\n\toption enabled '1'\n");
    r2.write("/etc/config/upnpd", "config upnpd 'config'\n\toption use_stun '0'\n");
    r2.write(
        "/etc/sysctl.d/96-g100-conntrack.conf",
        "# User custom override\nnet.netfilter.nf_conntrack_max=65536\n",
    );
    run_phase(r2.path(), Phase::Main).unwrap();
    assert!(!r2.is_rc_enabled("usteer"));
    assert_eq!(r2.uci("mwan3").get("wan", "enabled"), Some("0"));
    assert_eq!(r2.uci("upnpd").get("config", "stun_host"), Some("stun.sipgate.net"));
    assert_eq!(r2.uci("upnpd").get("config", "force_forwarding"), Some("1"));
    assert_eq!(r2.uci("upnpd").get("config", "use_stun"), None);
    assert!(r2
        .read("/etc/sysctl.d/96-g100-conntrack.conf")
        .contains("nf_conntrack_max=65536"));

    // 3. S09 pre-v4.0.2 oversized 10-cn-domains.conf (>512 KiB) clamps cachesize ONCE,
    //    then future upgrade preserves user's raised cachesize; R7 fixes uhttpd :80 race;
    //    R4 handles local- kernel + release restore; R5 preserves user-customized mcode_intel.bin!
    let r3 = TestRoot::new("extra-s09-r4-r5-r7");
    r3.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r3.write("/etc/config/ipsec_gw", "config ipsec_gw 'main'\n\toption enabled '1'\n");
    r3.write("/etc/ipsec-gw/enabled", "1\n");
    let big_dns = "server=/example.cn/223.5.5.5\n".repeat(20_000); // >524 KiB
    r3.write("/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf", &big_dns);
    r3.write(
        "/etc/ipsec-gw/dnsmasq.d/99-extra.conf",
        "cache-size=8000\n",
    );
    r3.write("/etc/config/dhcp", "config dnsmasq\n\toption cachesize '10000'\n");
    // Already-migrated ferro_apid_uhttpd_init='1' but squashfs re-enabled S50uhttpd!
    r3.write(
        "/etc/config/system",
        "config system\n\toption ferro_apid_uhttpd_init '1'\n",
    );
    r3.write("/etc/config/uhttpd", "config uhttpd 'main'\n\toption redirect_https '0'\n");
    r3.add_init_service("uhttpd", 50, true);
    // Local kernel comment-out test
    r3.write("/etc/openwrt_release", "DISTRIB_REVISION='local-test'\n");
    r3.write(
        "/etc/apk/repositories.d/g100s-kmods.list",
        "https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v5.0.10/packages.adb\n\
         # https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v4.0.0/packages.adb\n\
         https://custom.example.org/packages.adb\n",
    );
    // Customized mcode_intel.bin (differs from /rom) MUST be preserved in sysupgrade.conf!
    r3.write("/rom/etc/firmware/zte/zx279133/mcode_intel.bin", "ROM_DEFAULT");
    r3.write("/etc/firmware/zte/zx279133/mcode_intel.bin", "USER_CUSTOM_NPU_FW");
    r3.write(
        "/etc/sysupgrade.conf",
        "/etc/firmware/zte/zx279133/mcode_intel.bin\n",
    );

    run_phase(r3.path(), Phase::Main).unwrap();
    assert_eq!(r3.uci("ipsec_gw").get("main", "dns_mode"), Some("compact"));
    assert_eq!(r3.uci("ipsec_gw").get("main", "cn_dns"), Some("223.5.5.5"));
    assert!(r3.join("/etc/ipsec-gw/10-cn-domains.conf.full.bak").is_file());
    assert_eq!(r3.uci("dhcp").get("@dnsmasq[0]", "cachesize"), Some("2000"));
    assert_eq!(r3.read("/etc/ipsec-gw/dnsmasq.d/99-extra.conf"), "cache-size=2000\n");
    assert!(!r3.is_rc_enabled("uhttpd"));
    let kmods_local = r3.read("/etc/apk/repositories.d/g100s-kmods.list");
    assert!(kmods_local.contains("# local kernel: https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v5.0.10/packages.adb"));
    assert!(kmods_local.contains("# https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v4.0.0/packages.adb"));
    assert!(kmods_local.contains("https://custom.example.org/packages.adb"));
    assert!(r3
        .read("/etc/sysupgrade.conf")
        .contains("/etc/firmware/zte/zx279133/mcode_intel.bin"));

    // Now user raises cachesize to 4096 and upgrades to release 6.0.1 -> cachesize preserved, kmods restored to v6.0.1!
    let mut dhcp = r3.uci("dhcp");
    dhcp.set("@dnsmasq[0]", "cachesize", "4096");
    dhcp.save_if_dirty().unwrap();
    r3.write("/etc/openwrt_release", "DISTRIB_REVISION='r1'\n");
    r3.write("/etc/zwrt_version", "6.0.1\n");
    run_phase(r3.path(), Phase::Main).unwrap();
    assert_eq!(r3.uci("dhcp").get("@dnsmasq[0]", "cachesize"), Some("4096"));
    let kmods_rel = r3.read("/etc/apk/repositories.d/g100s-kmods.list");
    assert!(kmods_rel.contains("https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v6.0.1/packages.adb"));
    assert!(kmods_rel.contains("# https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v4.0.0/packages.adb"));
    assert!(kmods_rel.contains("https://custom.example.org/packages.adb"));
}

// ============================================================================
// Red-Team Regression Guards (#1229 Bugs 1, 3, 4, 5)
// ============================================================================
#[test]
fn redteam_regressions_failed_restore_legacy_disabled_phy_defer_prerelease_kmods() {
    // 1. Failed preinit restore ("failed" volatile + JSON marker) MUST NOT be treated as upgrade:
    //    fresh fallback LAN (192.168.100.1), TZ (CST-8), and ZWRT Wi-Fi MUST apply!
    let r_fail = TestRoot::new("rt-failed-restore");
    r_fail.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r_fail.setup_factory_mac("c4:70:0b:11:22:33");
    r_fail.setup_fresh_base_configs();
    r_fail.setup_fresh_wifi_with_eht160();
    r_fail.write("/tmp/zwrt-config-restored", "failed\n");
    r_fail.write(
        "/overlay/.zwrt/config-restored.json",
        "{\"status\":\"failed\",\"boot_id\":\"b1\",\"archive_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}\n",
    );
    let rep_e = run_phase(r_fail.path(), Phase::Early).unwrap();
    assert!(!rep_e.is_upgrade, "failed restore must fall back to fresh mode");
    let rep_m = run_phase(r_fail.path(), Phase::Main).unwrap();
    assert!(!rep_m.is_upgrade);
    assert_eq!(r_fail.uci("network").get("lan", "ipaddr"), Some("192.168.100.1"));
    assert_eq!(r_fail.uci("system").get("@system[0]", "timezone"), Some("CST-8"));
    assert_eq!(r_fail.uci("wireless").get("default_radio1", "ssid"), Some("FerroOS"));
    assert_eq!(r_fail.uci("wireless").get("default_radio1", "disabled"), Some("0"));

    // 2. Legacy & v6.0 single-quoted 10_disable_services parsing + S10 non-re-enable guard (#1250)
    let r_dis = TestRoot::new("rt-legacy-disabled");
    r_dis.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r_dis.add_init_service("zx279133-wan-ports", 19, false);
    r_dis.write("/etc/config/firewall", "config defaults\n\toption input 'REJECT'\n");
    r_dis.write(
        "/etc/uci-defaults/10_disable_services",
        "#!/bin/sh\n\
         '/etc/init.d/zx279133-wan-ports' disable\n\
         '/etc/init.d/cron' disable\n\
         \"/etc/init.d/aria2\" disable\n\
         /etc/init.d/tailscale disable\n\
         '/etc/init.d/--bad' disable\n\
         \nexit 0\n",
    );
    run_phase(r_dis.path(), Phase::Main).unwrap();
    // S10 MUST NOT re-enable zx279133-wan-ports when single-quoted in 10_disable_services!
    assert!(!r_dis.is_rc_enabled("zx279133-wan-ports"));
    assert_eq!(
        r_dis.read("/etc/backup/legacy-disabled-services.txt"),
        "aria2\ncron\ntailscale\nzx279133-wan-ports\n"
    );
    let mode = fs::metadata(r_dis.join("/etc/backup/legacy-disabled-services.txt"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    // 3. Fresh-boot PHY present with uncommitted /etc/config/wireless MUST defer S12 (NOT stamp 14!)
    let r_phy = TestRoot::new("rt-phy-defer");
    r_phy.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r_phy.setup_fresh_base_configs();
    r_phy.mkdir("/sys/class/ieee80211/phy0");
    // wireless missing/uncommitted while phy0 exists -> must defer at S12 (schema stays 11)
    let err = run_phase(r_phy.path(), Phase::Main).expect_err("expected S12 defer when phy0 present but wireless uncommitted");
    assert!(err.contains("S12 deferred"), "unexpected err: {err}");
    assert_eq!(status(r_phy.path()).unwrap().schema_version, 11);
    // Once 10-wifi-detect commits wireless, retry succeeds & configures ZWRT Wi-Fi -> schema 14!
    r_phy.setup_fresh_wifi_with_eht160();
    let rep_ok = run_phase(r_phy.path(), Phase::Main).unwrap();
    assert_eq!(rep_ok.end_schema, CURRENT_SCHEMA);
    assert_eq!(r_phy.uci("wireless").get("default_radio1", "ssid"), Some("FerroOS"));
    assert_eq!(r_phy.uci("wireless").get("default_radio1", "disabled"), Some("0"));

    // 4. R4 prerelease hyphenated version upgrade (v6.0.0-rc1 -> v6.0.0)
    let r_pre = TestRoot::new("rt-prerelease-kmods");
    r_pre.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0-rc1");
    run_phase(r_pre.path(), Phase::Main).unwrap();
    assert!(r_pre
        .read("/etc/apk/repositories.d/g100s-kmods.list")
        .contains("/kmods/v6.0.0-rc1/packages.adb"));
    r_pre.write("/etc/zwrt_version", "6.0.0\n");
    run_phase(r_pre.path(), Phase::Main).unwrap();
    let updated = r_pre.read("/etc/apk/repositories.d/g100s-kmods.list");
    assert!(updated.contains("/kmods/v6.0.0/packages.adb"));
    assert!(!updated.contains("v6.0.0-rc1"));

    // 5. R4 kernel-ABI pinned feed: migrates legacy v6.2.3 URL to abi-7.3.10-<vermagic12>-r36
    //    and reuses the exact same URL across minor releases sharing the same kernel ABI!
    let r_abi = TestRoot::new("rt-abi-kmods");
    r_abi.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.2.4");
    r_abi.write(
        "/etc/apk/repositories.d/g100s-kmods.list",
        "# G100S / G100P signed kernel modules\nhttps://heroicus.github.io/ZWRT-G100S-17N3/kmods/v6.2.3/packages.adb\n",
    );
    r_abi.write(
        "/rom/lib/apk/db/installed",
        "P:base-files\nV:16~4d0d0056a\n\nP:kernel\nV:7.3.10~e13cb57e123b5f9d8978b88e8ca9f035-r36\nA:aarch64_cortex-a53\n\n",
    );
    run_phase(r_abi.path(), Phase::Main).unwrap();
    let abi_list = r_abi.read("/etc/apk/repositories.d/g100s-kmods.list");
    assert!(
        abi_list.contains("/kmods/abi-7.3.10-e13cb57e123b-r36/packages.adb"),
        "expected ABI-pinned feed URL: {abi_list}"
    );
    assert!(!abi_list.contains("v6.2.3"));
    // Bumping firmware to 6.2.5 with same kernel ABI keeps the exact same feed URL (zero change)
    r_abi.write("/etc/zwrt_version", "6.2.5\n");
    run_phase(r_abi.path(), Phase::Main).unwrap();
    assert_eq!(r_abi.read("/etc/apk/repositories.d/g100s-kmods.list"), abi_list);
}

#[test]
fn v602_wifi_cleanup_scrubs_legacy_s13_params_preserves_custom_and_syncs_mlo_backup() {
    let root = TestRoot::new("v602-wifi-clean");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.2");
    root.write(
        "/etc/config/ferroos",
        "config migration 'migration'\n\toption schema_version '14'\n\toption last_firmware '6.0.1'\n",
    );
    root.write(
        "/etc/config/system",
        "config system\n\toption hostname 'FerroOS'\n\toption g100s_wifi_lowlat_v213 '1'\n\toption g100s_wifi_uapsd_v507 '1'\n",
    );
    root.mkdir("/sys/class/ieee80211/phy0");

    let legacy_s13_mu = "\
\toption he_mu_edca_ac_vo_aifsn '2'\n\
\toption he_mu_edca_ac_vo_ecwmin '3'\n\
\toption he_mu_edca_ac_vo_ecwmax '4'\n\
\toption he_mu_edca_ac_vo_timer '2'\n\
\toption he_mu_edca_ac_vi_aifsn '3'\n\
\toption he_mu_edca_ac_vi_ecwmin '4'\n\
\toption he_mu_edca_ac_vi_ecwmax '5'\n\
\toption he_mu_edca_ac_vi_timer '2'\n\
\toption he_mu_edca_ac_be_aifsn '3'\n\
\toption he_mu_edca_ac_be_ecwmin '4'\n\
\toption he_mu_edca_ac_be_ecwmax '7'\n\
\toption he_mu_edca_ac_be_timer '2'\n\
\toption he_mu_edca_ac_bk_aifsn '15'\n\
\toption he_mu_edca_ac_bk_ecwmin '6'\n\
\toption he_mu_edca_ac_bk_ecwmax '9'\n\
\toption he_mu_edca_ac_bk_timer '8'\n";

    // radio0: legacy S13 MU_EDCA + EHT40 -> MU_EDCA deleted & EHT40 normalized to EHT20.
    // radio1: user-customized MU_EDCA (be_timer='16') + tx_burst='0' + vht_txop_ps='0' ->
    //         tx_burst/vht_txop_ps deleted, custom MU_EDCA & EHT160/channel/country preserved!
    // zte_wifi7_mlo: dtim_period='1' -> '2', SSID 'Q.' & key/MLO preserved!
    let live_wireless = format!(
        "config wifi-device 'radio0'\n\
         \toption type 'mac80211'\n\
         \toption band '2g'\n\
         \toption channel '6'\n\
         \toption htmode 'EHT40'\n\
         \toption country 'CN'\n\
         {legacy_s13_mu}\n\
         config wifi-device 'radio1'\n\
         \toption type 'mac80211'\n\
         \toption band '5g'\n\
         \toption channel '36'\n\
         \toption htmode 'EHT160'\n\
         \toption country 'CN'\n\
         \toption tx_burst '0'\n\
         \toption vht_txop_ps '0'\n\
         {}\n\
         config wifi-iface 'zte_wifi7_mlo'\n\
         \toption zte_owner 'zte-wifi7-v2'\n\
         \toption ifname 'zte-mld0'\n\
         \tlist device 'radio0'\n\
         \tlist device 'radio1'\n\
         \toption mode 'ap'\n\
         \toption network 'lan'\n\
         \toption mlo '1'\n\
         \toption ssid 'Q.'\n\
         \toption encryption 'sae-compat'\n\
         \toption key 'MySecretPass88'\n\
         \toption dtim_period '1'\n\
         \toption uapsd '1'\n",
        legacy_s13_mu.replace("he_mu_edca_ac_be_timer '2'", "he_mu_edca_ac_be_timer '16'")
    );
    root.write("/etc/config/wireless", &live_wireless);

    // Also populate /etc/config/.zte-wifi7-original with HE40 + tx_burst='0' + dtim_period='1'
    let orig_backup = format!(
        "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'HE40'\n{legacy_s13_mu}\n\
         config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption tx_burst '0'\n\toption vht_txop_ps '0'\n{legacy_s13_mu}\n\
         config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Q.'\n\toption dtim_period '1'\n\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'Q.'\n\toption dtim_period '1'\n"
    );
    root.write("/etc/config/.zte-wifi7-original/original", &orig_backup);
    root.write(
        "/etc/config/.zte-wifi7-original/aps",
        "config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption dtim_period '1'\n\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption dtim_period '1'\n",
    );
    root.write("/etc/config/.zte-wifi7-original/enabled", "oldhash\n");
    root.write("/etc/config/.zte-wifi7-original/owner", "oldowner\n");
    root.write("/etc/config/.zte-wifi7-original/manifest", "old  original\n");

    let rep1 = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep1.end_schema, CURRENT_SCHEMA);
    assert_eq!(
        root.uci("system").get("@system[0]", "g100s_wifi_clean_v602"),
        Some("1")
    );

    let w = root.uci("wireless");
    assert_eq!(w.get("radio0", "htmode"), Some("EHT20"));
    assert_eq!(w.get("radio0", "channel"), Some("6"));
    assert_eq!(w.get("radio0", "country"), Some("CN"));
    assert_eq!(w.get("radio0", "he_mu_edca_ac_vo_aifsn"), None);
    assert_eq!(w.get("radio0", "he_mu_edca_ac_be_timer"), None);

    assert_eq!(w.get("radio1", "htmode"), Some("EHT160"));
    assert_eq!(w.get("radio1", "tx_burst"), None);
    assert_eq!(w.get("radio1", "vht_txop_ps"), None);
    // Custom MU_EDCA on radio1 strictly preserved!
    assert_eq!(w.get("radio1", "he_mu_edca_ac_be_timer"), Some("16"));

    assert_eq!(w.get("zte_wifi7_mlo", "ssid"), Some("Q."));
    assert_eq!(w.get("zte_wifi7_mlo", "key"), Some("MySecretPass88"));
    assert_eq!(w.get("zte_wifi7_mlo", "mlo"), Some("1"));
    assert_eq!(w.get("zte_wifi7_mlo", "dtim_period"), Some("2"));

    // Backup snapshot also cleaned (HE40 -> HE20, tx_burst=0 & legacy MU_EDCA deleted, dtim_period=1 -> 2)
    let cleaned_orig = root.read("/etc/config/.zte-wifi7-original/original");
    assert!(cleaned_orig.contains("option htmode 'HE20'"), "{cleaned_orig}");
    assert!(!cleaned_orig.contains("tx_burst"), "{cleaned_orig}");
    assert!(!cleaned_orig.contains("he_mu_edca_"), "{cleaned_orig}");
    assert!(cleaned_orig.contains("option dtim_period '2'"), "{cleaned_orig}");

    // Second pass is a strict no-op (even if user subsequently sets dtim_period='1' manually)
    let mut w_manual = root.uci("wireless");
    w_manual.set("zte_wifi7_mlo", "dtim_period", "1");
    w_manual.save_if_dirty().unwrap();
    run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(root.uci("wireless").get("zte_wifi7_mlo", "dtim_period"), Some("1"));
}

#[test]
fn zx279132_g7615_and_g7615a_migration_respects_1100mhz_syzygy_and_wifi6_isolation() {
    for compat in ["zte,g7615", "zte,g7615a"] {
        let root = TestRoot::new(&format!("zx279132-{}", compat.replace(',', "_")));
        root.write_bytes(
            "/proc/device-tree/compatible",
            format!("{compat}\0zte,zx279132\0").as_bytes(),
        );
        root.write("/tmp/sysinfo/board_name", &format!("{compat}\n"));
        root.write(
            "/proc/mtd",
            "dev:    size   erasesize  name\n\
             mtd0: 00100000 00020000 \"u-boot\"\n\
             mtd4: 00c00000 00020000 \"kernel\"\n\
             mtd6: 06800000 00020000 \"rootfs\"\n\
             mtd7: 07d00000 00020000 \"rootfs_data\"\n",
        );
        root.write("/proc/meminfo", "MemTotal: 400000 kB\nCmaTotal: 8192 kB\n");
        root.write("/etc/zwrt_version", "6.1.1\n");
        root.write(
            "/etc/config/system",
            "config system\n\toption hostname 'FerroOS'\n\toption timezone 'UTC'\n",
        );
        root.write(
            "/etc/config/cpufreq",
            "config cpufreq\n\toption governor 'schedutil'\n\toption maxfreq '1200000'\n",
        );
        root.write(
            "/etc/config/dhcp",
            "config dnsmasq\n\toption filter_aaaa '1'\n",
        );
        root.write(
            "/etc/config/network",
            "config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\n\
             config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n",
        );
        root.write(
            "/etc/apk/repositories.d/distfeeds.list",
            "https://downloads.openwrt.org/releases/25.12/targets/zte/zx279133/packages/packages.adb\n",
        );
        root.write("/etc/modules.d/mt7996e", "mt7996e\n");
        root.add_init_service("zram", 15, true);
        root.mkdir("/sys/class/ieee80211/phy0");
        root.write(
            "/etc/config/wireless",
            "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'HE20'\n\n\
             config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'HE80'\n\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'OpenWrt'\n\toption encryption 'none'\n\toption disabled '1'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'OpenWrt'\n\toption encryption 'none'\n\toption disabled '1'\n",
        );

        // preinit-mru must be a strict no-op on MT7916 Wi-Fi 6 boards
        assert!(!preinit_mru(root.path()).unwrap());
        assert_eq!(root.read("/etc/modules.d/mt7996e"), "mt7996e\n");

        run_phase(root.path(), Phase::Early).unwrap();
        assert_eq!(
            root.uci("system").get("@system[0]", "compat_version"),
            Some("1.0")
        );

        let rep = run_phase(root.path(), Phase::Main).unwrap();
        assert_eq!(rep.end_schema, CURRENT_SCHEMA);

        // S04: ZRAM + timezone + filter_aaaa=0
        let sys = root.uci("system");
        assert_eq!(sys.get("@system[0]", "timezone"), Some("CST-8"));
        assert_eq!(sys.get("@system[0]", "zram_enabled"), Some("1"));
        assert_eq!(sys.get("@system[0]", "zram_size_mb"), Some("192"));
        assert_eq!(root.uci("dhcp").get("@dnsmasq[0]", "filter_aaaa"), Some("0"));

        // S06: ZX279132 1100 MHz safe ceiling + 500 MHz minfreq (clamps 1200000 -> 1100000)
        let cf = root.uci("cpufreq");
        assert_eq!(cf.get("@cpufreq[0]", "governor"), Some("performance"));
        assert_eq!(cf.get("@cpufreq[0]", "minfreq"), Some("500000"));
        assert_eq!(cf.get("@cpufreq[0]", "maxfreq"), Some("1100000"));

        // R4: distfeeds silenced, but NO g100s-kmods.list created
        assert!(root
            .read("/etc/apk/repositories.d/distfeeds.list")
            .starts_with("# https://"));
        assert!(!root.join("/etc/apk/repositories.d/g100s-kmods.list").exists());

        // R5: /etc/ferro kept across sysupgrade
        assert!(root.read("/etc/sysupgrade.conf").contains("/etc/ferro"));

        // Wi-Fi 6 isolation: mt7996e untouched, HE80 never forced to EHT160, country=CN seeded
        assert_eq!(root.read("/etc/modules.d/mt7996e"), "mt7996e\n");
        let w = root.uci("wireless");
        assert_eq!(w.get("radio1", "htmode"), Some("HE80"));
        assert_eq!(w.get("radio1", "country"), Some("CN"));
        assert_eq!(w.get("default_radio1", "ssid"), Some("FerroOS"));
        assert_eq!(w.get("default_radio1", "disabled"), Some("0"));
        // R1: NO zx201_conduit section added
        assert!(root.uci("network").section_by_name("zx201_conduit").is_none());
    }
}

#[test]
fn suite_g7715v5_fresh_ath12k_fttr_217m_ubi_idempotent() {
    const MTD_G7715V5: &str = "\
dev:    size   erasesize  name
mtd0: 00300000 00020000 \"u-boot\"
mtd6: 01000000 00020000 \"kernel\"
mtd7: 0d900000 00020000 \"ubi\"
";
    let root = TestRoot::new("g7715v5-fresh");
    // 512M RAM with 96M CMA -> ~343 MiB usable non-CMA RAM
    root.setup_board("zte,g7715v5", MTD_G7715V5, 449_536, 98_304, "6.1.1");
    root.setup_factory_mac("34:97:f6:aa:bb:cc");
    root.setup_fresh_base_configs();

    // DT nodes for G7715V5: ZX279201 companion LAN + FTTR + ath12k PHY (NO mt7996e!)
    root.write_bytes(
        "/proc/device-tree/soc/ethernet@19000000/zte,companion-lan",
        &[0, 0, 0, 1],
    );
    root.write_bytes(
        "/proc/device-tree/soc/ethernet@19000000/zte,companion-fttr",
        b"",
    );
    root.write_bytes(
        "/proc/device-tree/soc/ethernet@19000000/label",
        b"eth0\0",
    );
    root.mkdir("/sys/class/ieee80211/phy0");
    root.write(
        "/etc/board.json",
        r#"{
  "model": { "id": "zte,g7715v5" },
  "network": {
    "lan": { "ports": ["lan1", "lan2", "lan3", "lan4"] },
    "wan": { "device": "pon" },
    "zx201_conduit": { "device": "eth0", "protocol": "none" }
  },
  "wlan": {
    "phy0": {
      "path": "pci0000:00/0000:00:00.0/0000:01:00.0",
      "info": {
        "bands": {
          "2G": { "modes": ["EHT20", "EHT40"] },
          "5G": { "modes": ["EHT80", "EHT160"] }
        }
      }
    }
  }
}
"#,
    );
    root.write(
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\
         \toption type 'mac80211'\n\
         \toption path 'pci0000:00/0000:00:00.0/0000:01:00.0'\n\
         \toption band '2g'\n\
         \toption channel '6'\n\
         \toption htmode 'EHT20'\n\n\
         config wifi-iface 'default_radio0'\n\
         \toption device 'radio0'\n\
         \toption network 'lan'\n\
         \toption mode 'ap'\n\
         \toption ssid 'OpenWrt'\n\
         \toption encryption 'none'\n\
         \toption disabled '1'\n\n\
         config wifi-device 'radio1'\n\
         \toption type 'mac80211'\n\
         \toption path 'pci0000:00/0000:00:00.0/0000:01:00.0'\n\
         \toption band '5g'\n\
         \toption channel '36'\n\
         \toption htmode 'EHT80'\n\n\
         config wifi-iface 'default_radio1'\n\
         \toption device 'radio1'\n\
         \toption network 'lan'\n\
         \toption mode 'ap'\n\
         \toption ssid 'OpenWrt'\n\
         \toption encryption 'none'\n\
         \toption disabled '1'\n",
    );
    root.write(
        "/etc/apk/repositories.d/distfeeds.list",
        "https://downloads.openwrt.org/releases/25.12/targets/zte/zx279133/packages/packages.adb\n\
         https://downloads.openwrt.org/releases/25.12/packages/aarch64_cortex-a53/base/packages.adb\n",
    );

    // 1. Preinit MRU must be a no-op on ath12k G7715V5
    let pre_changed = crate::early::run_preinit_mru(&crate::env::Env::new(root.path()), 0).unwrap();
    assert!(!pre_changed);
    assert!(!root.join("/etc/modules.d/mt7996e").exists());

    // 2. Early phase: E1 sets compat_version='1.0' for 217M shared UBI
    let early = run_phase(root.path(), Phase::Early).unwrap();
    assert!(early.warnings.is_empty());
    assert_eq!(root.uci("system").get("@system[0]", "compat_version"), Some("1.0"));

    // 3. Main phase: full migration
    let main = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(main.end_schema, CURRENT_SCHEMA);
    assert!(main.warnings.is_empty(), "unexpected warnings: {:?}", main.warnings);

    // LAN stays 192.168.1.1 (not G100S 192.168.100.1), fttr0 bridged, zx201_conduit preserved
    let net = root.uci("network");
    assert_eq!(net.get("lan", "ipaddr"), Some("192.168.1.1"));
    assert_eq!(net.get("zx201_conduit", "device"), Some("eth0"));
    assert_eq!(net.get("zx201_conduit", "proto"), Some("none"));
    let br_ports = net.get_list("@device[0]", "ports");
    assert!(br_ports.contains(&"fttr0"), "expected fttr0 in br-lan: {br_ports:?}");

    // ZRAM configured for 512M/96M-CMA board (192 MiB LZ4)
    let sys = root.uci("system");
    assert_eq!(sys.get("@system[0]", "zram_enabled"), Some("1"));
    assert_eq!(sys.get("@system[0]", "zram_size_mb"), Some("192"));
    assert_eq!(sys.get("@system[0]", "zram_comp_algo"), Some("lz4"));

    // Wi-Fi fresh baseline applied WITHOUT mt7996e MRU / S13 / S14 hacks
    assert!(!root.join("/etc/modules.d/mt7996e").exists());
    let w = root.uci("wireless");
    assert_eq!(w.get("radio0", "country"), Some("CN"));
    assert_eq!(w.get("radio1", "country"), Some("CN"));
    assert_eq!(w.get("radio1", "htmode"), Some("EHT160"));
    assert!(
        w.get_list("radio0", "hostapd_options").is_empty(),
        "must not inject mt7996e he_twt_responder=0 onto ath12k"
    );
    for radio in ["radio0", "radio1"] {
        assert_eq!(w.get(radio, "he_twt_responder"), None);
        assert_eq!(w.get(radio, "mu_beamformer"), None);
        assert_eq!(w.get(radio, "he_mu_beamformer"), None);
        assert_eq!(w.get(radio, "eht_mu_beamformer"), None);
    }
    assert_eq!(sys.get("@system[0]", "g100s_wifi_mt7993_hygiene_v651"), None);
    assert_eq!(w.get("default_radio1", "uapsd"), None);

    // distfeeds comments broken upstream target, does NOT create G100-specific g100s-kmods.list
    let dist = root.read("/etc/apk/repositories.d/distfeeds.list");
    assert!(dist.contains("# https://downloads.openwrt.org/releases/25.12/targets/zte/zx279133/"));
    assert!(!root.join("/etc/apk/repositories.d/g100s-kmods.list").exists());

    // /etc/ferro preserved in sysupgrade.conf
    let sysup = root.read("/etc/sysupgrade.conf");
    assert!(sysup.contains("/etc/ferro"));

    // Second pass is 100% idempotent
    let main2 = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(main2.end_schema, CURRENT_SCHEMA);
    assert!(main2.warnings.is_empty());
}

#[test]
fn suite_f7015tv3_wired_only_fresh_and_idempotent() {
    const MTD_F7015TV3_230M: &str = "\
dev:    size   erasesize  name
mtd0: 00300000 00020000 \"u-boot\"
mtd1: 00200000 00020000 \"others\"
mtd2: 00400000 00020000 \"parameter tags\"
mtd3: 01000000 00020000 \"kernel\"
mtd4: 0e600000 00020000 \"ubi\"
";
    let root = TestRoot::new("f7015tv3-wired-only");
    root.setup_board("zte,f7015tv3", MTD_F7015TV3_230M, 482_752, 0, "6.1.1");
    root.setup_fresh_base_configs();
    root.add_init_service("zram", 15, true);
    root.add_init_service("zx279133-wan-ports", 19, false);
    root.add_init_service("uhttpd", 50, true);
    root.add_init_service("rpcd", 12, true);
    root.add_init_service("swanctl", 90, true);
    // Wired-only F7015TV3: PON DT node present, blue:lan1..4 LEDs present,
    // ZERO wireless UCI, ZERO ieee80211 PHY, ZERO mt7996e module, ZERO FTTR DT!
    root.mkdir("/proc/device-tree/soc/ethernet@19000000/pon");
    for idx in 1..=4 {
        root.mkdir(&format!("/sys/class/leds/blue:lan{idx}"));
    }
    root.setup_factory_mac("a4:12:34:56:78:9a");

    // 1. preinit_mru is a clean no-op on wired-only F7015TV3
    assert!(!preinit_mru(root.path()).unwrap());

    // 2. Phase::Early: consolidates PON, sets DUID-LL from factory MAC, syncs compat_version=1.0
    let early_rep = run_phase(root.path(), Phase::Early).unwrap();
    assert_eq!(early_rep.end_schema, 2);
    assert!(early_rep.warnings.is_empty(), "{:?}", early_rep.warnings);
    assert_eq!(
        root.uci("system").get("@system[0]", "compat_version"),
        Some("1.0")
    );
    assert_eq!(
        root.uci("network").get("globals", "dhcp_default_duid"),
        Some("00030001a4123456789a")
    );

    // 3. Phase::Main: reaches CURRENT_SCHEMA with zero errors/warnings and zero wireless files
    let main_rep = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(main_rep.end_schema, CURRENT_SCHEMA);
    assert!(main_rep.warnings.is_empty(), "{:?}", main_rep.warnings);
    assert!(!root.join("/etc/config/wireless").exists());
    assert!(!root.join("/etc/modules.d/mt7996e").exists());

    let net = root.uci("network");
    assert_eq!(net.get("lan", "ipaddr"), Some("192.168.1.1"));
    assert_eq!(net.get("zx201_conduit", "device"), None);

    let sys = root.uci("system");
    assert_eq!(sys.get("@system[0]", "compat_version"), Some("1.0"));
    assert_eq!(sys.get("@system[0]", "timezone"), Some("CST-8"));
    assert_eq!(sys.get("@system[0]", "zram_enabled"), Some("1"));
    assert_eq!(sys.get("@system[0]", "zram_size_mb"), Some("192"));
    assert_eq!(sys.get("led_lan1", "sysfs"), Some("blue:lan1"));
    assert_eq!(sys.get("led_lan4", "sysfs"), Some("blue:lan4"));

    let fw = root.uci("firewall");
    assert_eq!(fw.get("@defaults[0]", "flow_offloading"), Some("1"));
    assert_eq!(fw.get("@defaults[0]", "flow_offloading_hw"), Some("1"));
    assert_eq!(fw.get("@defaults[0]", "fullcone"), Some("2"));

    let cf = root.uci("cpufreq");
    assert_eq!(cf.get("@cpufreq[0]", "governor"), Some("performance"));
    assert_eq!(cf.get("@cpufreq[0]", "maxfreq"), Some("1200000"));

    assert_eq!(root.uci("dhcp").get("@dnsmasq[0]", "filter_aaaa"), Some("0"));
    assert!(root.read("/etc/sysupgrade.conf").contains("/etc/ferro"));
    assert!(root.join("/etc/ferro").is_dir());

    let st = status(root.path()).unwrap();
    assert!(st.up_to_date);
    assert_eq!(st.board, "zte,f7015tv3");
    assert!(!st.is_g100);

    // 4. Pass 2 is 100% idempotent with zero crashes
    let pass2 = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(pass2.start_schema, CURRENT_SCHEMA);
    assert_eq!(pass2.end_schema, CURRENT_SCHEMA);
    assert!(pass2.warnings.is_empty(), "{:?}", pass2.warnings);
    assert!(!root.join("/etc/config/wireless").exists());
}

#[test]
fn bpi_r4_migration_preserves_1800mhz_cpu_skips_zte_guards_and_keeps_ferro_dir() {
    let root = TestRoot::new("bpi-r4-clean");
    root.write("/tmp/sysinfo/board_name", "bananapi,bpi-r4\n");
    root.write_bytes(
        "/proc/device-tree/compatible",
        b"bananapi,bpi-r4\0mediatek,mt7988a\0",
    );
    root.write(
        "/proc/meminfo",
        "MemTotal:       4096000 kB\nMemAvailable:   3600000 kB\n",
    );
    root.write("/etc/zwrt_version", "6.1.1\n");
    root.write(
        "/etc/config/system",
        "config system\n\toption hostname 'FerroOS-R4'\n\toption compat_version '1.1'\n",
    );
    root.write(
        "/etc/config/network",
        "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n",
    );
    root.write(
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '400000'\n\toption maxfreq '1800000'\n",
    );
    root.write(
        "/etc/config/firewall",
        "config defaults\n\toption syn_flood '1'\n",
    );
    root.write("/sys/class/net/sfp-wan/type", "1\n");
    root.write("/sys/class/net/sfp-wan/address", "00:11:22:33:44:55\n");

    // Preinit MRU must NOT patch mt7996e with ZTE-only zte_mru=1 on BPI-R4
    root.write("/etc/modules.d/mt7996e", "mt7996e\n");
    assert!(!preinit_mru(root.path()).unwrap());
    assert_eq!(root.read("/etc/modules.d/mt7996e"), "mt7996e\n");

    let st0 = status(root.path()).unwrap();
    assert_eq!(st0.board, "bananapi,bpi-r4");
    assert!(!st0.is_g100);

    // Phase::Early + Phase::Main complete cleanly with zero errors
    let rep_early = run_phase(root.path(), Phase::Early).unwrap();
    assert_eq!(rep_early.end_schema, 2);
    let rep_main = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep_main.end_schema, CURRENT_SCHEMA);

    // 1. MT7988A 1800 MHz CPUFreq MUST NOT be clamped to ZX279133 1200 MHz!
    let cf = root.uci("cpufreq");
    assert_eq!(cf.get("@cpufreq[0]", "maxfreq"), Some("1800000"));
    assert_eq!(cf.get("@cpufreq[0]", "minfreq"), Some("400000"));
    assert_eq!(cf.get("@cpufreq[0]", "governor"), Some("schedutil"));

    // 2. 4 GiB BPI-R4 MUST NOT receive the 512 MiB G100 conntrack=16384 cap!
    assert!(!root.join("/etc/sysctl.d/96-g100-conntrack.conf").exists());

    // 3. No ZTE PON config or compat_version clobbering
    assert!(!root.join("/etc/config/pon").exists());
    assert_eq!(
        root.uci("system").get("@system[0]", "compat_version"),
        Some("1.1")
    );

    // 4. Standard OpenWrt firewall flow_offloading_hw + /etc/ferro sysupgrade keep ARE configured
    let fw = root.uci("firewall");
    assert_eq!(fw.get("@defaults[0]", "flow_offloading"), Some("1"));
    assert_eq!(fw.get("@defaults[0]", "flow_offloading_hw"), Some("1"));
    assert!(root.read("/etc/sysupgrade.conf").contains("/etc/ferro"));
    assert_eq!(
        root.uci("network").get("globals", "dhcp_default_duid"),
        Some("00030001001122334455")
    );

    // 5. Pass 2 is strictly idempotent
    let rep2 = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep2.start_schema, CURRENT_SCHEMA);
    assert_eq!(rep2.end_schema, CURRENT_SCHEMA);
}

// ============================================================================
// Suite: Pure x86_64 Generic (QEMU / Intel N100, eth0/eth1, zero ZTE/Wi-Fi/MTD/UBI)
// ============================================================================
#[test]
fn suite_x86_64_generic_fresh_and_idempotent() {
    let root = TestRoot::new("x86-64-generic");
    let _ = fs::remove_dir_all(root.join("/proc/device-tree"));
    root.write("/sys/devices/virtual/dmi/id/sys_vendor", "QEMU\n");
    root.write(
        "/sys/devices/virtual/dmi/id/product_name",
        "Standard PC (Q35 + ICH9, 2009)\n",
    );
    root.write("/tmp/sysinfo/board_name", "qemu-standard-pc-q35-ich9-2009\n");
    root.write(
        "/proc/meminfo",
        "MemTotal:        4194304 kB\nMemAvailable:    3800000 kB\n",
    );
    root.write("/etc/zwrt_version", "6.1.1\n");

    // Global unicast NICs eth0 (LAN) + eth1 (WAN) — no ZTE factory partition, no MTD, no Wi-Fi PHYs
    root.write("/sys/class/net/eth0/type", "1\n");
    root.write("/sys/class/net/eth0/address", "00:e0:4c:20:00:01\n");
    root.mkdir("/sys/class/net/eth0/device");
    root.write("/sys/class/net/eth1/type", "1\n");
    root.write("/sys/class/net/eth1/address", "00:e0:4c:20:00:02\n");
    root.mkdir("/sys/class/net/eth1/device");

    root.write(
        "/etc/config/ferroos",
        "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n",
    );
    root.write(
        "/etc/config/system",
        "config system\n\toption hostname 'FerroOS'\n\toption timezone 'UTC'\n\toption zonename 'UTC'\n",
    );
    root.write(
        "/etc/config/network",
        "config interface 'loopback'\n\toption device 'lo'\n\toption proto 'static'\n\n\
         config globals 'globals'\n\toption ula_prefix 'fd00::/48'\n\n\
         config interface 'lan'\n\toption device 'eth0'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n\toption netmask '255.255.255.0'\n\n\
         config interface 'wan'\n\toption device 'eth1'\n\toption proto 'dhcp'\n",
    );
    root.write(
        "/etc/config/firewall",
        "config defaults\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\n",
    );
    root.write(
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '800000'\n\toption maxfreq '3400000'\n",
    );
    root.write(
        "/etc/config/uhttpd",
        "config uhttpd 'main'\n\toption home '/www'\n",
    );
    root.write("/www/ferro/index.html", "<!doctype html>\n");
    root.add_init_service("uhttpd", 50, true);

    assert_eq!(preinit_mru(root.path()).unwrap(), false);
    let r_early = run_phase(root.path(), Phase::Early).unwrap();
    assert_eq!(r_early.end_schema, 2);
    let r_main = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(r_main.end_schema, CURRENT_SCHEMA);
    assert!(r_main.warnings.is_empty(), "warnings: {:?}", r_main.warnings);

    let st = status(root.path()).unwrap();
    assert!(st.up_to_date);
    assert!(!st.is_g100);
    assert_eq!(st.board, "qemu-standard-pc-q35-ich9-2009");

    // S02 generated DUID-LL from eth0 MAC; S03 did NOT clobber lan.device='eth0' or IP!
    let net = root.uci("network");
    assert_eq!(net.get("globals", "dhcp_default_duid"), Some("0003000100e04c200001"));
    assert_eq!(net.get("lan", "device"), Some("eth0"));
    assert_eq!(net.get("lan", "ipaddr"), Some("192.168.1.1"));
    assert_eq!(net.get("globals", "packet_steering"), None);

    // S05 enabled software flow_offloading='1' with flow_offloading_hw='0' (safe for generic x86 NICs)
    let fw = root.uci("firewall");
    assert_eq!(fw.get("@defaults[0]", "flow_offloading"), Some("1"));
    assert_eq!(fw.get("@defaults[0]", "flow_offloading_hw"), Some("0"));

    // S06 did NOT throttle x86_64 cpufreq to 1200 MHz!
    let cf = root.uci("cpufreq");
    assert_eq!(cf.get("@cpufreq[0]", "maxfreq"), Some("3400000"));
    assert_eq!(cf.get("@cpufreq[0]", "minfreq"), Some("800000"));

    // S07 did NOT write 16384-entry G100 conntrack cap!
    assert!(!root.join("/etc/sysctl.d/96-g100-conntrack.conf").exists());

    // R5 ensured /etc/ferro persistence across x86_64 sysupgrade
    assert!(root.read("/etc/sysupgrade.conf").contains("/etc/ferro"));
    // S01 did NOT fabricate /etc/config/pon on a non-PON machine
    assert!(!root.join("/etc/config/pon").exists());

    // Pass 2 must be strictly idempotent
    let r_main2 = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(r_main2.start_schema, CURRENT_SCHEMA);
    assert_eq!(r_main2.end_schema, CURRENT_SCHEMA);
}

// ============================================================================
// Suite 10: Realtek Taurus (`RTL9617C` / `tianyi,tyfza1-2p5g`) Early + Main
// ============================================================================
#[test]
fn suite10_realtek_taurus_early_and_main_idempotent_without_zte_side_effects() {
    let root = TestRoot::new("s10-taurus");
    root.write("/tmp/sysinfo/board_name", "tianyi,tyfza1-2p5g\n");
    root.write_bytes(
        "/proc/device-tree/compatible",
        b"tianyi,tyfza1-2p5g\0realtek,rtl9617c\0",
    );
    root.write(
        "/proc/mtd",
        "dev:    size   erasesize  name\n\
         mtd0: 00040000 00020000 \"boot\"\n\
         mtd3: 0f5c0000 00020000 \"ubi_device\"\n",
    );
    root.write(
        "/proc/meminfo",
        "MemTotal:       456704 kB\nCmaTotal:       0 kB\n",
    );
    root.write("/etc/zwrt_version", "6.0.4\n");
    root.setup_fresh_base_configs();

    // Realtek Taurus hardware nodes: pon0 + 4f5500000.pon + rtw89 Wi-Fi 6 (NO mt7996e, NO zte-pon)
    root.write("/sys/bus/platform/devices/4f5500000.pon/factory_onu_mac", "C4:70:0B:96:17:02\n");
    root.write("/sys/class/net/pon0/address", "c4:70:0b:96:17:02\n");
    root.mkdir("/sys/class/ieee80211/phy0");
    root.write(
        "/etc/config/pon",
        "config pon 'pon'\n\toption mode 'epon-d10g'\n\toption onu_mac 'C4:70:0B:96:17:02'\n",
    );
    root.write(
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'HE20'\n\n\
         config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ssid 'Taurus-2G'\n\toption encryption 'sae-mixed'\n\n\
         config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'HE80'\n\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ssid 'Taurus-5G'\n\toption encryption 'sae-mixed'\n",
    );
    root.write(
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '400000'\n\toption maxfreq '1200000'\n",
    );

    // Phase::Early -> syncs compat_version='1.0' (fitblk) without creating ZTE-only files
    let env = crate::env::Env::new(root.path());
    assert!(env.is_taurus_board());
    assert!(env.has_pon_hardware());
    assert_eq!(env.board_name(), "tianyi,tyfza1-2p5g");
    assert_eq!(env.read_factory_mac(), Some([0xc4, 0x70, 0x0b, 0x96, 0x17, 0x02]));
    let _early = run_phase(root.path(), Phase::Early).unwrap();
    assert_eq!(root.uci("system").get("@system[0]", "compat_version"), Some("1.0"));

    // Phase::Main Pass 1
    let main1 = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(main1.end_schema, CURRENT_SCHEMA);

    // Taurus-safe behaviors verified:
    // - ZRAM 192 MiB configured on 512 MiB board
    assert_eq!(root.uci("system").get("@system[0]", "zram_size_mb"), Some("192"));
    // - /etc/ferro preserved across fitblk sysupgrade
    assert!(root.read("/etc/sysupgrade.conf").contains("/etc/ferro"));
    // - Upstream rtl9617c-pon-control `/etc/config/pon` (`config pon 'pon'`) untouched
    assert_eq!(root.uci("pon").get("pon", "mode"), Some("epon-d10g"));
    assert!(!root.join("/etc/config/zte_pon").exists());
    // - ZTE-only cpufreq minfreq 688128 NOT forced on Cortex-A55
    assert_eq!(root.uci("cpufreq").get("@cpufreq[0]", "minfreq"), Some("400000"));
    // - ZTE-only LAN .100.1 rewrite skipped
    assert_eq!(root.uci("network").get("lan", "ipaddr"), Some("192.168.1.1"));
    // - Zero MT7996E / ZTE kmod / ZTE wan-ports artifacts created
    assert!(!root.join("/etc/modules.d/mt7996e").exists());
    assert!(!root.join("/etc/opkg/g100s-kmods.list").exists());
    assert!(!root.join("/etc/hotplug.d/iface/98-zx279133-wan-ports").exists());
    // - rtw89 Wi-Fi 6 config untouched
    assert_eq!(root.uci("wireless").get("radio0", "htmode"), Some("HE20"));
    assert_eq!(root.uci("wireless").get("radio1", "htmode"), Some("HE80"));

    // Phase::Main Pass 2 -> strictly idempotent (zero schema churn, zero file mutations)
    let before_sys = root.read("/etc/config/system");
    let before_pon = root.read("/etc/config/pon");
    let before_net = root.read("/etc/config/network");
    let before_wl = root.read("/etc/config/wireless");
    let main2 = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(main2.start_schema, CURRENT_SCHEMA);
    assert_eq!(main2.end_schema, CURRENT_SCHEMA);
    assert_eq!(root.read("/etc/config/system"), before_sys);
    assert_eq!(root.read("/etc/config/pon"), before_pon);
    assert_eq!(root.read("/etc/config/network"), before_net);
    assert_eq!(root.read("/etc/config/wireless"), before_wl);
}

#[test]
fn suite_realtek_taurus_pt1500_pt1570_tyfca1_fresh_guards_and_idempotency() {
    const MTD_TAURUS_FITBLK: &str = "\
dev:    size   erasesize  name\n\
mtd0: 00200000 00020000 \"boot\"\n\
mtd1: 00040000 00020000 \"env\"\n\
mtd2: 00040000 00020000 \"env2\"\n\
mtd3: 00040000 00020000 \"static_conf\"\n\
mtd4: 0f5c0000 00020000 \"ubi_device\"\n";

    // 1. PT1500-H10 (wired-only RTL9617C, no Wi-Fi PHY, no /etc/config/wireless, PE0+PE1 free)
    let pt1500 = TestRoot::new("taurus-pt1500");
    pt1500.write("/tmp/sysinfo/board_name", "youhua,pt1500-h10-2p5g\n");
    pt1500.write_bytes(
        "/proc/device-tree/compatible",
        b"youhua,pt1500-h10-2p5g\0realtek,rtl9617c\0",
    );
    pt1500.write("/proc/mtd", MTD_TAURUS_FITBLK);
    pt1500.write("/proc/meminfo", "MemTotal:       498000 kB\nCmaTotal:            0 kB\n");
    pt1500.write("/etc/zwrt_version", "6.1.1\n");
    pt1500.setup_fresh_base_configs();
    pt1500.setup_random_netdev("pon0", "00:e0:4c:15:00:01");
    pt1500.write("/etc/modules.d/mt7996e", "mt7996e\n");
    pt1500.write_exec("/etc/init.d/zx279133-wan-ports", "#!/bin/sh /etc/rc.common\nSTART=20\n");

    // preinit-mru MUST NOT touch mt7996e on Taurus
    assert!(!preinit_mru(pt1500.path()).unwrap());
    assert!(!pt1500.read("/etc/modules.d/mt7996e").contains("zte_mru="));

    let e1 = run_phase(pt1500.path(), Phase::Early).unwrap();
    assert_eq!(e1.end_schema, 2);
    assert_eq!(pt1500.uci("system").get("@system[0]", "compat_version"), Some("1.0"));
    assert!(
        !pt1500.join("/etc/config/pon").exists(),
        "must not create ZTE /etc/config/pon on Taurus"
    );
    assert_eq!(
        pt1500.uci("network").get("globals", "dhcp_default_duid"),
        Some("0003000100e04c150001")
    );

    let m1 = run_phase(pt1500.path(), Phase::Main).unwrap();
    assert_eq!(m1.end_schema, CURRENT_SCHEMA);
    assert!(m1.warnings.is_empty(), "{:?}", m1.warnings);
    // Keeps 192.168.1.1 (not G100S 192.168.100.1), sets ZRAM 192M, filter_aaaa=0, /etc/ferro kept
    assert_eq!(pt1500.uci("network").get("lan", "ipaddr"), Some("192.168.1.1"));
    assert_eq!(pt1500.uci("system").get("@system[0]", "zram_size_mb"), Some("192"));
    assert_eq!(pt1500.uci("dhcp").get("@dnsmasq[0]", "filter_aaaa"), Some("0"));
    // Preserves valid Taurus 500 MHz OPP instead of overwriting with ZTE's 688128 kHz!
    assert_eq!(pt1500.uci("cpufreq").get("@cpufreq[0]", "minfreq"), Some("500000"));
    assert_eq!(pt1500.uci("cpufreq").get("@cpufreq[0]", "maxfreq"), Some("1200000"));
    assert!(pt1500.read("/etc/sysupgrade.conf").contains("/etc/ferro"));
    // Non-ZTE guards: no zx279133-wan-ports, no g100s-kmods.list, no wireless mutation
    assert!(!pt1500.is_rc_enabled("zx279133-wan-ports"));
    assert!(!pt1500.join("/etc/apk/repositories.d/g100s-kmods.list").exists());
    assert!(!pt1500.join("/etc/config/wireless").exists());

    let st = status(pt1500.path()).unwrap();
    assert!(!st.is_g100);
    assert!(st.is_realtek_taurus);
    assert!(st.up_to_date);
    assert_eq!(st.board, "youhua,pt1500-h10-2p5g");

    // Pass 2 strictly idempotent
    let m2 = run_phase(pt1500.path(), Phase::Main).unwrap();
    assert_eq!(m2.start_schema, CURRENT_SCHEMA);
    assert_eq!(m2.end_schema, CURRENT_SCHEMA);

    // 2. PT1570-H10-CT (Wi-Fi 6 rtw89 + WFO + USB 3.0)
    let pt1570 = TestRoot::new("taurus-pt1570");
    pt1570.write("/tmp/sysinfo/board_name", "youhua,pt1570-h10-ct-2p5g\n");
    pt1570.write_bytes(
        "/proc/device-tree/compatible",
        b"youhua,pt1570-h10-ct-2p5g\0realtek,rtl9617c\0",
    );
    pt1570.write("/proc/mtd", MTD_TAURUS_FITBLK);
    pt1570.write("/proc/meminfo", "MemTotal:       498000 kB\nCmaTotal:            0 kB\n");
    pt1570.write("/etc/zwrt_version", "6.1.1\n");
    pt1570.setup_fresh_base_configs();
    pt1570.mkdir("/sys/class/ieee80211/phy0");
    pt1570.mkdir("/sys/class/ieee80211/phy1");
    pt1570.write(
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '5g'\n\toption htmode 'HE80'\n\toption channel '36'\n\n\
         config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption disabled '1'\n",
    );
    run_phase(pt1570.path(), Phase::Early).unwrap();
    run_phase(pt1570.path(), Phase::Main).unwrap();
    // Must NOT rewrite rtw89 Wi-Fi 6 HE80 into ZTE Wi-Fi 7 EHT160 or force ZWRT SSID!
    let w1570 = pt1570.uci("wireless");
    assert_eq!(w1570.get("radio0", "htmode"), Some("HE80"));
    assert_eq!(w1570.get("default_radio0", "disabled"), Some("1"));
    assert_eq!(pt1570.uci("cpufreq").get("@cpufreq[0]", "maxfreq"), Some("1200000"));

    // 3. TYFCA1 2.5G (RTL9607DM GPON/EPON): MUST cap CPUFreq at 1050 MHz (prevent 1100+ MHz lockup!)
    let tyfca1 = TestRoot::new("taurus-tyfca1");
    tyfca1.write("/tmp/sysinfo/board_name", "tianyi,tyfca1-2p5g\n");
    tyfca1.write_bytes(
        "/proc/device-tree/compatible",
        b"tianyi,tyfca1-2p5g\0realtek,rtl9617c\0",
    );
    tyfca1.write("/proc/mtd", MTD_TAURUS_FITBLK);
    tyfca1.write("/proc/meminfo", "MemTotal:       498000 kB\nCmaTotal:            0 kB\n");
    tyfca1.write("/etc/zwrt_version", "6.1.1\n");
    tyfca1.setup_fresh_base_configs();
    // Simulate a config requesting unsafe 1200 MHz (and unset minfreq) on RTL9607DM
    tyfca1.write(
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'schedutil'\n\toption maxfreq '1200000'\n",
    );
    run_phase(tyfca1.path(), Phase::Early).unwrap();
    run_phase(tyfca1.path(), Phase::Main).unwrap();
    assert_eq!(tyfca1.uci("system").get("@system[0]", "compat_version"), Some("1.0"));
    assert_eq!(
        tyfca1.uci("cpufreq").get("@cpufreq[0]", "maxfreq"),
        Some("1050000"),
        "TYFCA1 RTL9607DM must clamp maxfreq to 1050000 kHz"
    );
    assert_eq!(tyfca1.uci("cpufreq").get("@cpufreq[0]", "minfreq"), Some("400000"));
}

#[test]
fn tyfza1_fpga_and_asic_migration_is_taurus_safe_with_zero_zte_leakage() {
    const MTD_TYFZA1_256M: &str = "\
dev:    size   erasesize  name
mtd0: 00200000 00020000 \"boot\"
mtd1: 00040000 00020000 \"env\"
mtd2: 00040000 00020000 \"env2\"
mtd3: 00040000 00020000 \"static_conf\"
mtd4: 0f5c0000 00020000 \"ubi_device\"
";

    for (tag, compat) in [
        ("tyfza1-fpga", "tianyi,tyfza1-2p5g"),
        ("tyfza1-ct", "chinatelecom,tyfza1-2p5g"),
        ("tyfza1-generic", "tianyi,tyfza1"),
        ("tyfza1-asic", "tianyi,tyfza1-2p5g-asic"),
    ] {
        let root = TestRoot::new(tag);
        root.setup_board(compat, MTD_TYFZA1_256M, 497_664, 0, "6.1.1");
        root.setup_fresh_base_configs();
        root.add_init_service("zram", 15, true);
        root.write("/etc/modules.d/mt7996e", "mt7996e\n");
        root.write(
            "/etc/config/cpufreq",
            "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '400000'\n\toption maxfreq '1000000'\n",
        );
        root.write(
            "/etc/config/pon",
            "config pon 'main'\n\toption device 'pon0'\n\toption mode '10gepon'\n",
        );
        root.mkdir("/sys/class/net/pon0");
        root.write("/sys/class/net/pon0/type", "1\n");
        root.write("/sys/class/net/pon0/address", "48:57:02:11:22:33\n");
        root.mkdir("/etc/apk/repositories.d");

        // Preinit MRU must NOT touch mt7996e on Realtek Taurus
        assert!(!preinit_mru(root.path()).unwrap());
        assert_eq!(root.read("/etc/modules.d/mt7996e"), "mt7996e\n");

        let env = crate::env::Env::new(root.path());
        assert!(!env.is_g100_board());
        assert!(env.is_tyfza1_board());
        assert!(env.is_realtek_taurus_board());
        assert!(env.has_pon_hardware());
        assert_eq!(env.find_pon_netdev().as_deref(), Some("pon0"));

        let rep_e = run_phase(root.path(), Phase::Early).unwrap();
        assert_eq!(rep_e.end_schema, 2);
        assert_eq!(
            root.uci("system").get("@system[0]", "compat_version"),
            Some("1.0")
        );
        assert_eq!(
            root.uci("network").get("globals", "dhcp_default_duid"),
            Some("00030001485702112233")
        );
        assert_eq!(root.uci("pon").get("main", "device"), Some("pon0"));
        assert_eq!(root.uci("pon").get("main", "mode"), Some("10gepon"));

        let rep_m = run_phase(root.path(), Phase::Main).unwrap();
        assert_eq!(rep_m.end_schema, CURRENT_SCHEMA);

        assert_eq!(root.uci("network").get("lan", "ipaddr"), Some("192.168.1.1"));
        assert_eq!(root.uci("system").get("@system[0]", "zram_size_mb"), Some("192"));
        assert_eq!(root.uci("system").get("@system[0]", "zram_comp_algo"), Some("lz4"));
        assert_eq!(root.uci("cpufreq").get("@cpufreq[0]", "minfreq"), Some("400000"));
        assert_eq!(root.uci("cpufreq").get("@cpufreq[0]", "maxfreq"), Some("1000000"));
        assert!(root.read("/etc/sysupgrade.conf").contains("/etc/ferro"));
        assert!(!root.join("/etc/apk/repositories.d/g100s-kmods.list").exists());
        assert_eq!(root.read("/etc/modules.d/mt7996e"), "mt7996e\n");
        assert!(root.uci("network").section_by_name("zx201_conduit").is_none());

        let st = status(root.path()).unwrap();
        assert!(st.up_to_date);
        assert!(!st.is_g100);
        assert_eq!(st.board, compat);
    }
}

#[test]
fn suite_gl_mt6000_emmc_fresh_guards_and_idempotency() {
    let root = TestRoot::new("gl-mt6000-emmc");
    root.write("/tmp/sysinfo/board_name", "glinet,gl-mt6000\n");
    root.write_bytes(
        "/proc/device-tree/compatible",
        b"glinet,gl-mt6000\0mediatek,mt7986a\0",
    );
    root.write(
        "/proc/meminfo",
        "MemTotal:       1048576 kB\nMemAvailable:    820000 kB\n",
    );
    root.write("/etc/zwrt_version", "6.1.1\n");
    root.write(
        "/etc/config/system",
        "config system\n\toption hostname 'Flint2'\n",
    );
    root.write(
        "/etc/config/network",
        "config globals 'globals'\n\n\
         config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.8.1'\n",
    );
    root.write(
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '400000'\n\toption maxfreq '2000000'\n",
    );
    root.write(
        "/etc/config/firewall",
        "config defaults\n\toption syn_flood '1'\n",
    );
    root.write(
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'HE20'\n\n\
         config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'HE160'\n",
    );
    root.write_exec("/etc/init.d/zram", "#!/bin/sh\nSTART=15\n");
    root.write("/sys/class/net/eth1/type", "1\n");
    root.write("/sys/class/net/eth1/address", "94:83:c4:12:34:56\n");
    root.write("/etc/modules.d/mt7915e", "mt7915e wed_enable=Y\n");
    root.write("/etc/modules.d/mt7996e", "mt7996e\n");

    assert!(!preinit_mru(root.path()).unwrap());
    assert_eq!(root.read("/etc/modules.d/mt7996e"), "mt7996e\n");
    assert_eq!(root.read("/etc/modules.d/mt7915e"), "mt7915e wed_enable=Y\n");

    let st0 = status(root.path()).unwrap();
    assert_eq!(st0.board, "glinet,gl-mt6000");
    assert!(!st0.is_g100);

    let rep_early = run_phase(root.path(), Phase::Early).unwrap();
    assert_eq!(rep_early.end_schema, 2);
    let rep_main = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep_main.end_schema, CURRENT_SCHEMA);

    let cf = root.uci("cpufreq");
    assert_eq!(cf.get("@cpufreq[0]", "maxfreq"), Some("2000000"));
    assert_eq!(cf.get("@cpufreq[0]", "governor"), Some("schedutil"));

    assert!(!root.join("/etc/sysctl.d/96-g100-conntrack.conf").exists());
    let sys = root.uci("system");
    assert_eq!(sys.get("@system[0]", "compat_version"), Some("1.0"));
    assert_eq!(sys.get("@system[0]", "zram_size_mb"), Some("256"));

    assert!(!root.join("/etc/config/pon").exists());
    let net = root.uci("network");
    assert_eq!(net.get("lan", "ipaddr"), Some("192.168.8.1"));
    assert_eq!(net.get("globals", "packet_steering"), None);
    assert_eq!(
        net.get("globals", "dhcp_default_duid"),
        Some("000300019483c4123456")
    );
    let wifi = root.uci("wireless");
    assert_eq!(wifi.get("radio0", "htmode"), Some("HE20"));
    assert_eq!(wifi.get("radio1", "htmode"), Some("HE160"));

    let fw = root.uci("firewall");
    assert_eq!(fw.get("@defaults[0]", "flow_offloading"), Some("1"));
    assert_eq!(fw.get("@defaults[0]", "flow_offloading_hw"), Some("1"));
    assert!(root.read("/etc/sysupgrade.conf").contains("/etc/ferro"));

    let rep2 = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep2.start_schema, CURRENT_SCHEMA);
    assert_eq!(rep2.end_schema, CURRENT_SCHEMA);
}

#[test]
fn suite_redmi_ax6000_ubootmod_fit_guards_and_idempotency() {
    let root = TestRoot::new("redmi-ax6000-ubootmod");
    root.write(
        "/tmp/sysinfo/board_name",
        "xiaomi,redmi-router-ax6000-ubootmod\n",
    );
    root.write_bytes(
        "/proc/device-tree/compatible",
        b"xiaomi,redmi-router-ax6000-ubootmod\0mediatek,mt7986a\0",
    );
    root.write(
        "/proc/meminfo",
        "MemTotal:        524288 kB\nMemAvailable:    390000 kB\n",
    );
    root.write("/etc/zwrt_version", "6.1.1\n");
    root.write(
        "/etc/config/system",
        "config system\n\toption hostname 'Redmi-AX6000'\n",
    );
    root.write(
        "/etc/config/network",
        "config globals 'globals'\n\n\
         config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n",
    );
    root.write(
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '400000'\n\toption maxfreq '2000000'\n",
    );
    root.write(
        "/etc/config/firewall",
        "config defaults\n\toption syn_flood '1'\n",
    );
    root.write_exec("/etc/init.d/zram", "#!/bin/sh\nSTART=15\n");
    root.write("/sys/class/net/wan/type", "1\n");
    root.write("/sys/class/net/wan/address", "28:d1:27:aa:bb:cc\n");

    assert!(!preinit_mru(root.path()).unwrap());
    let rep_early = run_phase(root.path(), Phase::Early).unwrap();
    assert_eq!(rep_early.end_schema, 2);
    let rep_main = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep_main.end_schema, CURRENT_SCHEMA);

    let sys = root.uci("system");
    assert_eq!(sys.get("@system[0]", "compat_version"), Some("1.0"));
    assert_eq!(sys.get("@system[0]", "zram_size_mb"), Some("192"));
    assert_eq!(
        root.uci("cpufreq").get("@cpufreq[0]", "maxfreq"),
        Some("2000000")
    );
    assert!(!root.join("/etc/sysctl.d/96-g100-conntrack.conf").exists());
    assert!(!root.join("/etc/config/pon").exists());
    assert_eq!(
        root.uci("network").get("globals", "dhcp_default_duid"),
        Some("0003000128d127aabbcc")
    );
    assert!(root.read("/etc/sysupgrade.conf").contains("/etc/ferro"));

    let rep2 = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep2.start_schema, CURRENT_SCHEMA);
    assert_eq!(rep2.end_schema, CURRENT_SCHEMA);
}

#[test]
fn suite_filogic_wifi7_duo_bt8_and_gl_mt3600be_guards_and_idempotency() {
    let bt8_mtd = "dev:    size   erasesize  name\n\
                   mtd0: 00400000 00020000 \"Bootloader\"\n\
                   mtd1: 07c00000 00020000 \"UBI_DEV\"\n";
    let r_bt8 = TestRoot::new("filogic-bt8");
    r_bt8.setup_board("asus,zenwifi-bt8", bt8_mtd, 1_048_576, 0, "6.1.1");
    r_bt8.write("/etc/modules.d/mt7996e", "mt7996e wed_enable=1\n");
    r_bt8.write("/etc/config/system", "config system\n\toption timezone 'UTC'\n");
    r_bt8.write(
        "/etc/config/network",
        "config globals 'globals'\n\n\
         config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n\n\
         config interface 'wan'\n\toption device 'wan'\n\toption proto 'dhcp'\n",
    );
    r_bt8.write(
        "/etc/config/firewall",
        "config defaults\n\toption input 'REJECT'\n",
    );
    r_bt8.write(
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'schedutil'\n\toption maxfreq '1800000'\n",
    );
    r_bt8.write_exec("/etc/init.d/zram", "#!/bin/sh\n");
    r_bt8.mkdir("/etc/sysctl.d");
    r_bt8.write("/sys/class/net/wan/type", "1\n");
    r_bt8.write("/sys/class/net/wan/address", "ac:9e:17:11:22:33\n");

    assert!(!preinit_mru(r_bt8.path()).unwrap());
    assert_eq!(
        r_bt8.read("/etc/modules.d/mt7996e"),
        "mt7996e wed_enable=1\n"
    );

    let rep_e = run_phase(r_bt8.path(), Phase::Early).unwrap();
    assert_eq!(rep_e.end_schema, 2);
    let rep_m = run_phase(r_bt8.path(), Phase::Main).unwrap();
    assert_eq!(rep_m.end_schema, CURRENT_SCHEMA);
    assert!(rep_m.warnings.is_empty(), "{:?}", rep_m.warnings);

    assert!(!r_bt8.join("/etc/config/pon").exists());
    assert_eq!(r_bt8.uci("network").get("lan", "ipaddr"), Some("192.168.1.1"));
    assert_eq!(
        r_bt8.uci("network").get("globals", "dhcp_default_duid"),
        Some("00030001ac9e17112233")
    );
    assert_eq!(
        r_bt8.uci("system").get("@system[0]", "compat_version"),
        Some("1.0")
    );
    assert_eq!(
        r_bt8.uci("system").get("@system[0]", "zram_size_mb"),
        Some("256")
    );
    assert_eq!(
        r_bt8.uci("cpufreq").get("@cpufreq[0]", "maxfreq"),
        Some("1800000")
    );
    assert_eq!(
        r_bt8.uci("firewall").get("@defaults[0]", "flow_offloading_hw"),
        Some("1")
    );
    assert!(!r_bt8.join("/etc/sysctl.d/96-g100-conntrack.conf").exists());
    assert_eq!(
        r_bt8.read("/etc/modules.d/mt7996e"),
        "mt7996e wed_enable=1\n"
    );
    assert!(r_bt8.read("/etc/sysupgrade.conf").contains("/etc/ferro"));

    let bt8_ubm_mtd = "dev:    size   erasesize  name\n\
                       mtd0: 00200000 00020000 \"bl2\"\n\
                       mtd1: 07e00000 00020000 \"UBI_DEV\"\n";
    let r_ubm = TestRoot::new("filogic-bt8-ubm");
    r_ubm.setup_board("asus,zenwifi-bt8-ubootmod", bt8_ubm_mtd, 1_048_576, 0, "6.1.1");
    r_ubm.write("/etc/config/system", "config system\n\toption timezone 'UTC'\n");
    run_phase(r_ubm.path(), Phase::Early).unwrap();
    assert_eq!(
        r_ubm.uci("system").get("@system[0]", "compat_version"),
        Some("1.0")
    );

    let mt3600_mtd = "dev:    size   erasesize  name\n\
                      mtd0: 00100000 00020000 \"BL2\"\n\
                      mtd6: 1d800000 00020000 \"ubi\"\n";
    let r_mt = TestRoot::new("filogic-gl-mt3600be");
    r_mt.setup_board("glinet,gl-mt3600be", mt3600_mtd, 524_288, 0, "6.1.1");
    r_mt.write("/etc/modules.d/mt7996e", "mt7996e\n");
    r_mt.write("/etc/config/system", "config system\n\toption timezone 'UTC'\n");
    r_mt.write(
        "/etc/config/network",
        "config globals 'globals'\n\n\
         config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n\n\
         config interface 'wan'\n\toption device 'eth0'\n\toption proto 'dhcp'\n",
    );
    r_mt.write(
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'schedutil'\n\toption maxfreq '2000000'\n",
    );
    r_mt.write_exec("/etc/init.d/zram", "#!/bin/sh\n");
    r_mt.mkdir("/etc/sysctl.d");
    r_mt.write("/sys/class/net/eth0/type", "1\n");
    r_mt.write("/sys/class/net/eth0/address", "94:83:c4:aa:bb:cc\n");

    assert!(!preinit_mru(r_mt.path()).unwrap());
    run_phase(r_mt.path(), Phase::Early).unwrap();
    let rep_mt = run_phase(r_mt.path(), Phase::Main).unwrap();
    assert_eq!(rep_mt.end_schema, CURRENT_SCHEMA);
    assert!(rep_mt.warnings.is_empty(), "{:?}", rep_mt.warnings);
    assert_eq!(
        r_mt.uci("network").get("globals", "dhcp_default_duid"),
        Some("000300019483c4aabbcc")
    );
    assert_eq!(
        r_mt.uci("system").get("@system[0]", "compat_version"),
        Some("1.0")
    );
    assert_eq!(
        r_mt.uci("system").get("@system[0]", "zram_size_mb"),
        Some("192")
    );
    assert_eq!(
        r_mt.uci("cpufreq").get("@cpufreq[0]", "maxfreq"),
        Some("2000000")
    );
    assert_eq!(r_mt.read("/etc/modules.d/mt7996e"), "mt7996e\n");
    assert!(r_mt.read("/etc/sysupgrade.conf").contains("/etc/ferro"));
    assert!(!r_mt.join("/etc/config/pon").exists());
    let rep_mt2 = run_phase(r_mt.path(), Phase::Main).unwrap();
    assert_eq!(rep_mt2.start_schema, CURRENT_SCHEMA);
    assert!(rep_mt2.warnings.is_empty());
}

#[test]
fn nanopi_r6s_and_r5s_migration_preserves_rockchip_freqs_sets_sw_flowtable_and_skips_zte_guards() {
    for (board_compat, soc_compat, max_khz, wan_dev, ram_kb) in [
        (
            "friendlyarm,nanopi-r6s",
            "rockchip,rk3588s",
            "2400000",
            "eth1",
            "8192000",
        ),
        (
            "friendlyarm,nanopi-r6c",
            "rockchip,rk3588s",
            "2400000",
            "eth0",
            "4096000",
        ),
        (
            "friendlyarm,nanopi-r5s",
            "rockchip,rk3568",
            "2000000",
            "eth0",
            "4096000",
        ),
    ] {
        let root = TestRoot::new(board_compat.replace(',', "_").as_str());
        root.write("/tmp/sysinfo/board_name", &format!("{board_compat}\n"));
        root.write_bytes(
            "/proc/device-tree/compatible",
            format!("{board_compat}\0{soc_compat}\0").as_bytes(),
        );
        root.write(
            "/proc/meminfo",
            &format!("MemTotal:       {ram_kb} kB\nMemAvailable:   {ram_kb} kB\n"),
        );
        root.write("/etc/zwrt_version", "6.1.1\n");
        root.write(
            "/etc/config/system",
            "config system\n\toption hostname 'FerroOS-NanoPi'\n",
        );
        root.write(
            "/etc/config/network",
            &format!(
                "config globals 'globals'\n\n\
                 config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n\n\
                 config interface 'wan'\n\toption device '{wan_dev}'\n\toption proto 'dhcp'\n"
            ),
        );
        root.write(
            "/etc/config/cpufreq",
            &format!(
                "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '408000'\n\toption maxfreq '{max_khz}'\n"
            ),
        );
        root.write(
            "/etc/config/firewall",
            "config defaults\n\toption syn_flood '1'\n",
        );
        root.write("/etc/sysctl.d/.keep", "");
        root.write(&format!("/sys/class/net/{wan_dev}/type"), "1\n");
        root.write(
            &format!("/sys/class/net/{wan_dev}/address"),
            "00:11:22:33:44:55\n",
        );

        root.write("/etc/modules.d/mt7996e", "mt7996e\n");
        assert!(!preinit_mru(root.path()).unwrap());
        assert_eq!(root.read("/etc/modules.d/mt7996e"), "mt7996e\n");

        let st0 = status(root.path()).unwrap();
        assert_eq!(st0.board, board_compat);
        assert!(!st0.is_g100);

        let rep_early = run_phase(root.path(), Phase::Early).unwrap();
        assert_eq!(rep_early.end_schema, 2);
        let rep_main = run_phase(root.path(), Phase::Main).unwrap();
        assert_eq!(rep_main.end_schema, CURRENT_SCHEMA);

        assert_eq!(
            root.uci("system").get("@system[0]", "compat_version"),
            Some("1.0")
        );

        let cf = root.uci("cpufreq");
        assert_eq!(cf.get("@cpufreq[0]", "maxfreq"), Some(max_khz));
        assert_eq!(cf.get("@cpufreq[0]", "governor"), Some("schedutil"));

        assert!(!root.join("/etc/sysctl.d/96-g100-conntrack.conf").exists());
        assert!(!root.join("/etc/config/pon").exists());
        assert_eq!(root.uci("network").get("lan", "ipaddr"), Some("192.168.1.1"));
        assert_eq!(root.uci("network").get("@globals[0]", "packet_steering"), None);

        let fw = root.uci("firewall");
        assert_eq!(fw.get("@defaults[0]", "flow_offloading"), Some("1"));
        assert_eq!(fw.get("@defaults[0]", "flow_offloading_hw"), Some("0"));
        assert!(root.read("/etc/sysupgrade.conf").contains("/etc/ferro"));
        assert_eq!(
            root.uci("network").get("globals", "dhcp_default_duid"),
            Some("00030001001122334455")
        );

        let rep2 = run_phase(root.path(), Phase::Main).unwrap();
        assert_eq!(rep2.start_schema, CURRENT_SCHEMA);
        assert_eq!(rep2.end_schema, CURRENT_SCHEMA);
    }
}

#[test]
fn v615_mlo_sec_auto_heal_cleans_stale_flags_preserves_valid_backup_and_is_one_shot() {
    use ferro_common::sha256::Sha256;

    let sha256_hex = |data: &[u8]| -> String {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize_hex()
    };
    let build_manifest = |entries: &[(&str, &[u8])]| -> String {
        let mut out = String::new();
        for (name, bytes) in entries {
            out.push_str(&sha256_hex(bytes));
            out.push_str("  ");
            out.push_str(name);
            out.push('\n');
        }
        out
    };

    let root = TestRoot::new("v615-mlo-sec-heal");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.1.5");
    root.write(
        "/etc/config/ferroos",
        "config migration 'migration'\n\toption schema_version '14'\n\toption last_firmware '6.1.4'\n",
    );
    root.write(
        "/etc/config/system",
        "config system\n\toption hostname 'FerroOS'\n\toption g100s_wifi_lowlat_v213 '1'\n\toption g100s_wifi_uapsd_v507 '1'\n\toption g100s_wifi_clean_v602 '1'\n",
    );
    root.mkdir("/sys/class/ieee80211/phy0");

    let live_wireless = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption channel '6'
\toption htmode 'EHT20'
\toption country 'CN'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption channel '36'
\toption htmode 'EHT160'
\toption country 'CN'

config wifi-iface 'zte_wifi7_mlo'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\tlist device 'radio0'
\tlist device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption ssid 'Ferro7'
\toption encryption 'sae'
\toption key 'StrongPass99'
\toption ieee80211w '2'
\toption ieee80211r '0'
\toption gcmp256 '1'
\toption sae_ext_key '1'
\toption beacon_prot '1'
\toption disabled '0'

config wifi-iface 'custom_mld'
\tlist device 'radio0'
\tlist device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption ssid 'CustomMLD'
\toption encryption 'sae-mixed'
\toption key 'StrongPass99'
\toption gcmp256 '1'
\toption sae_ext_key '1'
\toption beacon_prot '1'

config wifi-iface 'guest_compat'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'guest'
\toption ssid 'GuestCompat'
\toption encryption 'sae-compat'
\toption key 'GuestPass99'
\toption gcmp256 '1'
\toption sae_ext_key '1'
\toption beacon_prot '0'

config wifi-iface 'owe_ap'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'OpenOWE'
\toption encryption 'owe'
\toption gcmp256 '1'
\toption beacon_prot '1'

config wifi-iface 'legacy_psk2'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'iot'
\toption ssid 'LegacyIoT'
\toption encryption 'psk2'
\toption key 'IoTPass1234'
\toption gcmp256 '1'
";
    root.write("/etc/config/wireless", live_wireless);

    // Build an authentic intact .zte-wifi7-original backup matching zte-wifi7's exact digests.
    let orig_backup = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption channel '6'
\toption htmode 'EHT20'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption channel '36'
\toption htmode 'EHT160'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'Ferro7'
\toption encryption 'sae-compat'
\toption key 'StrongPass99'
\toption gcmp256 '1'
\toption sae_ext_key '1'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption ssid 'Ferro7'
\toption encryption 'sae-compat'
\toption key 'StrongPass99'
\toption gcmp256 '1'
\toption sae_ext_key '1'
";
    let aps_backup = "\
config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'Ferro7'
\toption encryption 'sae-compat'
\toption key 'StrongPass99'
\toption gcmp256 '1'
\toption sae_ext_key '1'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption ssid 'Ferro7'
\toption encryption 'sae-compat'
\toption key 'StrongPass99'
\toption gcmp256 '1'
\toption sae_ext_key '1'
";
    let pre_show = "\
snapshot.zte_wifi7_mlo=wifi-iface
snapshot.zte_wifi7_mlo.zte_owner='zte-wifi7-v2'
snapshot.zte_wifi7_mlo.ifname='zte-mld0'
snapshot.zte_wifi7_mlo.device='radio0' 'radio1'
snapshot.zte_wifi7_mlo.mode='ap'
snapshot.zte_wifi7_mlo.network='lan'
snapshot.zte_wifi7_mlo.mlo='1'
snapshot.zte_wifi7_mlo.ssid='Ferro7'
snapshot.zte_wifi7_mlo.encryption='sae'
snapshot.zte_wifi7_mlo.key='StrongPass99'
snapshot.zte_wifi7_mlo.ieee80211w='2'
snapshot.zte_wifi7_mlo.ieee80211r='0'
snapshot.zte_wifi7_mlo.gcmp256='1'
snapshot.zte_wifi7_mlo.sae_ext_key='1'
snapshot.zte_wifi7_mlo.beacon_prot='1'
snapshot.zte_wifi7_mlo.disabled='0'
";
    let enabled_before = format!("{}\n", sha256_hex(live_wireless.as_bytes()));
    let owner_before = format!("{}\n", sha256_hex(pre_show.as_bytes()));
    let merged_creds = format!("{}\n", sha256_hex(b"6:Ferro7\n12:StrongPass99"));
    let manifest_before = build_manifest(&[
        ("original", orig_backup.as_bytes()),
        ("aps", aps_backup.as_bytes()),
        ("enabled", enabled_before.as_bytes()),
        ("owner", owner_before.as_bytes()),
        ("merged_creds", merged_creds.as_bytes()),
    ]);
    root.write("/etc/config/.zte-wifi7-original/original", orig_backup);
    root.write("/etc/config/.zte-wifi7-original/aps", aps_backup);
    root.write("/etc/config/.zte-wifi7-original/enabled", &enabled_before);
    root.write("/etc/config/.zte-wifi7-original/owner", &owner_before);
    root.write("/etc/config/.zte-wifi7-original/merged_creds", &merged_creds);
    root.write("/etc/config/.zte-wifi7-original/manifest", &manifest_before);

    // 1. First Phase::Main run heals live wireless + syncs backup snapshot atomically.
    let rep1 = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep1.end_schema, CURRENT_SCHEMA);
    assert_eq!(
        root.uci("system").get("@system[0]", "g100s_wifi_mlo_sec_v615"),
        Some("1")
    );

    let w = root.uci("wireless");
    // zte_wifi7_mlo healed without touching ssid/key/encryption/channel/MLO state
    assert_eq!(w.get("zte_wifi7_mlo", "ssid"), Some("Ferro7"));
    assert_eq!(w.get("zte_wifi7_mlo", "key"), Some("StrongPass99"));
    assert_eq!(w.get("zte_wifi7_mlo", "encryption"), Some("sae"));
    assert_eq!(w.get("zte_wifi7_mlo", "ieee80211w"), Some("2"));
    assert_eq!(w.get("zte_wifi7_mlo", "mlo"), Some("1"));
    assert_eq!(w.get("zte_wifi7_mlo", "gcmp256"), None);
    assert_eq!(w.get("zte_wifi7_mlo", "sae_ext_key"), None);
    assert_eq!(w.get("zte_wifi7_mlo", "beacon_prot"), None);
    assert_eq!(w.get("radio1", "channel"), Some("36"));

    // custom_mld, guest_compat, owe_ap healed; explicit beacon_prot='0' and legacy psk2 preserved
    assert_eq!(w.get("custom_mld", "gcmp256"), None);
    assert_eq!(w.get("custom_mld", "sae_ext_key"), None);
    assert_eq!(w.get("custom_mld", "beacon_prot"), None);
    assert_eq!(w.get("guest_compat", "gcmp256"), None);
    assert_eq!(w.get("guest_compat", "sae_ext_key"), None);
    assert_eq!(w.get("guest_compat", "beacon_prot"), Some("0"));
    assert_eq!(w.get("owe_ap", "gcmp256"), None);
    assert_eq!(w.get("owe_ap", "beacon_prot"), None);
    assert_eq!(w.get("legacy_psk2", "gcmp256"), Some("1"));

    // Backup snapshot cleaned AND passes full zte-wifi7 intact_snapshot + valid_backup verification!
    let orig_after = fs::read(root.join("/etc/config/.zte-wifi7-original/original")).unwrap();
    let aps_after = fs::read(root.join("/etc/config/.zte-wifi7-original/aps")).unwrap();
    let enabled_after = fs::read(root.join("/etc/config/.zte-wifi7-original/enabled")).unwrap();
    let owner_after = fs::read(root.join("/etc/config/.zte-wifi7-original/owner")).unwrap();
    let merged_after = fs::read(root.join("/etc/config/.zte-wifi7-original/merged_creds")).unwrap();
    let manifest_after = root.read("/etc/config/.zte-wifi7-original/manifest");

    assert!(!String::from_utf8_lossy(&orig_after).contains("gcmp256"));
    assert!(!String::from_utf8_lossy(&orig_after).contains("sae_ext_key"));
    assert!(!String::from_utf8_lossy(&aps_after).contains("gcmp256"));
    assert!(!String::from_utf8_lossy(&aps_after).contains("sae_ext_key"));

    let live_after = fs::read(root.join("/etc/config/wireless")).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&enabled_after).trim(),
        sha256_hex(&live_after),
        "backup/enabled must track healed wireless bytes"
    );
    let post_show = "\
snapshot.zte_wifi7_mlo=wifi-iface
snapshot.zte_wifi7_mlo.zte_owner='zte-wifi7-v2'
snapshot.zte_wifi7_mlo.ifname='zte-mld0'
snapshot.zte_wifi7_mlo.device='radio0' 'radio1'
snapshot.zte_wifi7_mlo.mode='ap'
snapshot.zte_wifi7_mlo.network='lan'
snapshot.zte_wifi7_mlo.mlo='1'
snapshot.zte_wifi7_mlo.ssid='Ferro7'
snapshot.zte_wifi7_mlo.encryption='sae'
snapshot.zte_wifi7_mlo.key='StrongPass99'
snapshot.zte_wifi7_mlo.ieee80211w='2'
snapshot.zte_wifi7_mlo.ieee80211r='0'
snapshot.zte_wifi7_mlo.disabled='0'
";
    assert_eq!(
        String::from_utf8_lossy(&owner_after).trim(),
        sha256_hex(post_show.as_bytes()),
        "backup/owner must match healed zte_wifi7_mlo show digest"
    );
    let expected_manifest = build_manifest(&[
        ("original", &orig_after),
        ("aps", &aps_after),
        ("enabled", &enabled_after),
        ("owner", &owner_after),
        ("merged_creds", &merged_after),
    ]);
    assert_eq!(manifest_after, expected_manifest, "backup/manifest must stay 100% valid");

    // 2. Second pass is 100% idempotent (byte-for-byte unchanged).
    run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(fs::read(root.join("/etc/config/wireless")).unwrap(), live_after);
    assert_eq!(root.read("/etc/config/.zte-wifi7-original/manifest"), expected_manifest);

    // 3. Strict one-shot: future explicit user opt-in to gcmp256/sae_ext_key/beacon_prot is preserved!
    let mut w_optin = root.uci("wireless");
    w_optin.set("zte_wifi7_mlo", "gcmp256", "1");
    w_optin.set("zte_wifi7_mlo", "sae_ext_key", "1");
    w_optin.set("zte_wifi7_mlo", "beacon_prot", "1");
    w_optin.save_if_dirty().unwrap();
    run_phase(root.path(), Phase::Main).unwrap();
    let w_after_optin = root.uci("wireless");
    assert_eq!(w_after_optin.get("zte_wifi7_mlo", "gcmp256"), Some("1"));
    assert_eq!(w_after_optin.get("zte_wifi7_mlo", "sae_ext_key"), Some("1"));
    assert_eq!(w_after_optin.get("zte_wifi7_mlo", "beacon_prot"), Some("1"));
}

#[test]
fn wifi_mlo_sae_mixed_v620_migrates_mlo_sae_compat_once_and_preserves_non_mlo() {
    let root = TestRoot::new("v620-mlo-sae-mixed");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.2.0");
    root.write(
        "/etc/config/ferroos",
        "config migration 'migration'\n\toption schema_version '14'\n\toption last_firmware '6.1.5'\n",
    );
    root.write(
        "/etc/config/system",
        "config system\n\toption hostname 'FerroOS'\n\toption g100s_wifi_lowlat_v213 '1'\n\toption g100s_wifi_uapsd_v507 '1'\n\toption g100s_wifi_clean_v602 '1'\n\toption g100s_wifi_mlo_sec_v615 '1'\n",
    );
    root.mkdir("/sys/class/ieee80211/phy0");
    root.write(
        "/etc/config/wireless",
        "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption channel '6'
\toption htmode 'EHT20'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption channel '44'
\toption htmode 'EHT160'

config wifi-iface 'zte_wifi7_mlo'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\tlist device 'radio0'
\tlist device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption ssid 'Ferro7'
\toption encryption 'sae-compat'
\toption key 'StrongPass99'
\toption ieee80211w '0'
\toption disabled '0'

config wifi-iface 'guest_non_mlo'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '0'
\toption ssid 'GuestCompat'
\toption encryption 'sae-compat'
\toption key 'GuestPass88'
\toption ieee80211w '0'
",
    );

    run_phase(root.path(), Phase::Main).unwrap();
    let w = root.uci("wireless");
    assert_eq!(w.get("zte_wifi7_mlo", "encryption"), Some("sae-mixed"));
    assert_eq!(w.get("zte_wifi7_mlo", "ieee80211w"), Some("1"));
    assert_eq!(w.get("zte_wifi7_mlo", "ssid"), Some("Ferro7"));
    assert_eq!(w.get("zte_wifi7_mlo", "key"), Some("StrongPass99"));
    assert_eq!(w.get("guest_non_mlo", "encryption"), Some("sae-compat"));
    assert_eq!(w.get("guest_non_mlo", "ieee80211w"), Some("0"));
    assert_eq!(
        root.uci("system")
            .get("@system[0]", "g100s_wifi_mlo_sae_mixed_v620"),
        Some("1")
    );

    // One-shot: explicit later user opt-in back to sae-compat is preserved.
    let mut w2 = root.uci("wireless");
    w2.set("zte_wifi7_mlo", "encryption", "sae-compat");
    w2.set("zte_wifi7_mlo", "ieee80211w", "0");
    w2.save_if_dirty().unwrap();
    run_phase(root.path(), Phase::Main).unwrap();
    let w3 = root.uci("wireless");
    assert_eq!(w3.get("zte_wifi7_mlo", "encryption"), Some("sae-compat"));
    assert_eq!(w3.get("zte_wifi7_mlo", "ieee80211w"), Some("0"));
}

#[test]
fn upgrade_uses_rom_userspace_feeds_and_preserves_custom_dns_and_repos() {
    let root = TestRoot::new("onu-defaults");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.2.4");
    root.setup_fresh_base_configs();
    root.write(
        "/etc/config/ferroos",
        "config migration 'migration'\n option schema_version '14'\n option last_firmware '6.1.5'\n",
    );
    root.write(
        "/etc/config/dhcp",
        "config dnsmasq\n option rebind_protection '1'\n list rebind_domain '/office.lan/'\n\
         config dnsmasq 'guest'\n option rebind_protection '1'\n",
    );
    let dist = "/etc/apk/repositories.d/distfeeds.list";
    let custom = "/etc/apk/repositories.d/customfeeds.list";
    let rom: String = ["base", "packages", "luci", "routing", "telephony"]
        .iter()
        .map(|feed| format!("https://mirrors.ustc.edu.cn/openwrt/releases/25.12.6/packages/aarch64_cortex-a53/{feed}/packages.adb\n"))
        .collect();
    root.write(&format!("/rom{dist}"), &rom);
    let extra = "# local settings\nhttps://repo.example.org/packages.adb\n\
        https://repo.example.org/targets/zte/zx279133/packages/packages.adb\n\
        https://downloads.openwrt.org.example.org/releases/25.12.6/targets/zte/zx279133/packages.adb\n\
        https://downloads.openwrt.org/releases/24.10.4/packages/aarch64_cortex-a53/routing/packages.adb\n\
        https://mirrors.ustc.edu.cn/openwrt/releases/24.10.4/targets/zte/zx279133/packages.adb\n";
    let old = "https://downloads.openwrt.org/releases/25.12.5/packages/aarch64_cortex-a53";
    let target =
        "https://mirrors.ustc.edu.cn/openwrt/releases/25.12.6/targets/zte/zx279133/packages.adb";
    let preset = "https://downloads.openwrt.org/releases/25.12-SNAPSHOT/packages/aarch64_cortex-a53/packages/packages.adb";
    root.write(
        dist,
        &format!(
            "{extra}{old}/base/packages.adb\n{old}/video/packages.adb\n{target}\n{preset} # keep\n"
        ),
    );
    root.write(custom, &format!("{extra}  {preset}\r\n{preset} # keep\n"));
    for file in [dist, custom] {
        fs::set_permissions(root.join(file), fs::Permissions::from_mode(0o600)).unwrap();
    }

    for _ in 0..2 {
        run_phase(root.path(), Phase::Main).unwrap();
        let dhcp = root.uci("dhcp");
        assert_eq!(dhcp.get("@dnsmasq[0]", "rebind_protection"), Some("1"));
        assert_eq!(
            dhcp.get_list("@dnsmasq[0]", "rebind_domain"),
            ["/office.lan/", "/cn.ntp.org.cn/"]
        );
        assert!(dhcp.get_list("guest", "rebind_domain").is_empty());
        assert_eq!(
            root.read(dist),
            format!("{extra}{rom}# {target} (custom target built locally)\n{preset} # keep\n")
        );
        assert_eq!(root.read(custom), format!("{extra}{preset} # keep\n"));
        for file in [dist, custom] {
            assert_eq!(fs::metadata(root.join(file)).unwrap().mode() & 0o777, 0o600);
        }
        assert!(root
            .read("/etc/apk/repositories.d/g100s-kmods.list")
            .contains("/kmods/v6.2.4/"));
    }
}

fn panel_fixture(board: &str) -> TestRoot {
    let r = TestRoot::new("n3-panel");
    r.setup_board(board, MTD_UNIFIED_20, 524_288, 102_400, "6.2.4");
    r.setup_fresh_base_configs();
    r.write("/proc/device-tree/zte,lan-panel-v1", "");
    r.write("/etc/config/ferroos", "config migration 'migration'\n\toption schema_version '14'\n\toption last_firmware '6.2.4'\n");
    r.write(
        "/etc/config/network",
        "\
config device 'bridge'
    option name 'br-lan'
    list ports 'lan1'
    list ports 'lan2:u*' # keep lan2 comment
    list ports 'lan3'
    list ports 'lan4'

config device 'zte_iptv_br'
    option name 'br-iptv'
    list ports 'lan5'
    list ports 'pon.43'
    list ports 'pon.3990'
config interface 'lan5'
    option device 'lan3.43'
    option ifname 'lan1 lan2,lan5 lan50 mylan5 @lan5 lan5_backup'
    option ferro_bridge_port 'lan4'
    option username 'lan5'
    option password 'lan2 lan5'
config bridge-vlan
    option device 'br-lan'
    list ports 'lan3:t'
    list ports 'lan2:u*'
",
    );
    r.write(
        "/etc/config/zte_iptv",
        "\
config iptv 'main'
    option lan_ports 'lan5'
    list _pulled_ports 'lan5'
    list _pulled_port_specs 'lan5:u*'
    option vlan_id '43'
    option mcast_vlan '3990'
    option vlan_prio '3'
    option mode 'ipoe_bridge'
    option auth_user 'lan5'
",
    );
    r.write(
        "/etc/config/pon",
        "\
config pon 'main'
    list _l2br_pulled_bvlan '@bridge-vlan[0]|lan5:t'
    list _l2br_pulled_bvlan 'lan5|lan4:u*'
    list _l2br_pulled_specs 'lan2:u*'
    list _l2br_pulled_ports 'lan2'
    option loid 'lan5'
",
    );
    r
}

#[test]
fn n3_panel_preserves_physical_iptv_and_return_paths_once() {
    let r = panel_fixture("zte,g100s-17n3");
    let mode = std::fs::Permissions::from_mode(0o600);
    fs::set_permissions(r.join("/etc/config/network"), mode).unwrap();
    r.write(
        "/etc/config/ferro_uplink",
        "config uplink 'main'\n option lan_port 'lan3'\n",
    );
    r.write(
        "/etc/config/ferro_sec_guard",
        "config guard 'main'\n list trusted_port 'lan5.10'\n",
    );
    r.write("/etc/config/ferro_iface_limits", "config iface_limit 'lan2'\n option ifname 'lan2'\n option label 'lan2'\nconfig iface_limit 'guest'\n option kind 'ssid'\n option ifname 'lan3'\n");
    r.write(
        "/etc/config/wireless",
        "config wifi-iface 'lan5'\n option ssid 'lan5'\n option key 'lan2'\n",
    );
    let wifi = r.read("/etc/config/wireless");
    run_phase(r.path(), Phase::Early).unwrap();
    let net = r.uci("network");
    assert_eq!(net.file_mode(), 0o600);
    assert_eq!(
        net.get_list("bridge", "ports"),
        ["lan1", "lan3:u*", "lan4", "lan5"]
    );
    assert_eq!(
        net.get_list("zte_iptv_br", "ports"),
        ["lan2", "pon.43", "pon.3990"]
    );
    assert_eq!(
        net.get("lan5", "ifname"),
        Some("lan1 lan3,lan2 lan50 mylan5 @lan5 lan5_backup")
    );
    assert_eq!(net.get("lan5", "device"), Some("lan4.43"));
    assert_eq!(net.get("lan5", "ferro_bridge_port"), Some("lan5"));
    assert_eq!(net.get("lan5", "username"), Some("lan5"));
    assert_eq!(net.get("lan5", "password"), Some("lan2 lan5"));
    assert_eq!(
        net.get_list("@bridge-vlan[0]", "ports"),
        ["lan4:t", "lan3:u*"]
    );
    assert!(net
        .render()
        .contains("list ports 'lan3:u*' # keep lan2 comment"));
    let iptv = r.uci("zte_iptv");
    assert_eq!(iptv.get("main", "lan_ports"), Some("lan2"));
    assert_eq!(iptv.get_list("main", "_pulled_ports"), ["lan2"]);
    assert_eq!(iptv.get_list("main", "_pulled_port_specs"), ["lan2:u*"]);
    assert_eq!(iptv.get("main", "auth_user"), Some("lan5"));
    assert_eq!(iptv.get("main", "vlan_prio"), Some("3"));
    let pon = r.uci("pon");
    assert_eq!(
        pon.get_list("main", "_l2br_pulled_bvlan"),
        ["@bridge-vlan[0]|lan2:t", "lan5|lan5:u*"]
    );
    assert_eq!(pon.get_list("main", "_l2br_pulled_specs"), ["lan3:u*"]);
    assert_eq!(pon.get_list("main", "_l2br_pulled_ports"), ["lan3"]);
    assert_eq!(pon.get("main", "loid"), Some("lan5"));
    assert_eq!(r.uci("ferro_uplink").get("main", "lan_port"), Some("lan4"));
    assert_eq!(
        r.uci("ferro_sec_guard").get_list("main", "trusted_port"),
        ["lan2.10"]
    );
    assert_eq!(
        r.uci("ferro_iface_limits").get("lan2", "ifname"),
        Some("lan3")
    );
    assert_eq!(
        r.uci("ferro_iface_limits").get("lan2", "label"),
        Some("lan2")
    );
    assert_eq!(
        r.uci("ferro_iface_limits").get("guest", "ifname"),
        Some("lan3")
    );
    assert_eq!(r.read("/etc/config/wireless"), wifi);
    run_phase(r.path(), Phase::Main).unwrap();
    run_phase(r.path(), Phase::Early).unwrap();
    assert_eq!(r.uci("zte_iptv").render(), iptv.render());
    assert_eq!(
        r.uci("network").get_list("zte_iptv_br", "ports"),
        ["lan2", "pon.43", "pon.3990"]
    );
    assert_eq!(
        r.uci("ferroos").get("migration", "g100s_port_layout"),
        Some("panel-v1")
    );
    assert!(r
        .uci("ferroos")
        .get_list("migration", "g100s_port_pending")
        .is_empty());
}

#[test]
fn n3_panel_scope_and_fresh_install() {
    for board in ["zte,g100p-17n6", "zte,g100p-17n3-256m", "zte,g100s-17n3"] {
        let r = panel_fixture(board);
        if board == "zte,g100s-17n3" {
            fs::remove_file(r.join("/proc/device-tree/zte,lan-panel-v1")).unwrap();
        }
        let net = r.read("/etc/config/network");
        run_phase(r.path(), Phase::Early).unwrap();
        assert_eq!(r.read("/etc/config/network"), net);
        assert_eq!(r.uci("ferroos").get("migration", "g100s_port_layout"), None);
    }
    let r = panel_fixture("zte,zxen-g100s-17n3");
    r.setup_fresh_base_configs();
    let old = r.read("/etc/config/network");
    assert!(!run_phase(r.path(), Phase::Early).unwrap().is_upgrade);
    assert_eq!(old, r.read("/etc/config/network"));
    r.write("/tmp/zwrt-config-restored", "ok\n");
    run_phase(r.path(), Phase::Early).unwrap();
    assert_eq!(old, r.read("/etc/config/network"));
    assert_eq!(
        r.uci("ferroos").get("migration", "g100s_port_layout"),
        Some("panel-v1")
    );
}

#[test]
fn n3_panel_resume_checks_both_images_and_refuses_conflicts() {
    use ferro_common::sha256::sha256_hex;
    let r = panel_fixture("zte,g100s-17n3");
    let env = crate::env::Env::new(r.path());
    let raw = r.read("/etc/config/ferroos");
    let mut journal = raw.clone();
    let mut staged = Vec::new();
    for pkg in ["network", "zte_iptv", "pon"] {
        let name = format!("/etc/config/{pkg}");
        let before = r.read(&name);
        let after = crate::lan_panel::rewrite(pkg, &before);
        journal.push_str(&format!(
            " list g100s_port_pending '{pkg} {} {}'\n",
            sha256_hex(before.as_bytes()),
            sha256_hex(after.as_bytes())
        ));
        staged.push((name, before, after));
    }
    r.write("/etc/config/ferroos", &journal);
    r.write(&staged[0].0, &staged[0].2);
    r.write(
        &staged[2].0,
        "config pon 'main'\n option custom 'external change'\n",
    );
    assert!(crate::lan_panel::migrate(&env, true).is_err());
    assert_eq!(r.read(&staged[0].0), staged[0].2);
    assert_eq!(r.read(&staged[1].0), staged[1].1);
    r.write(&staged[2].0, &staged[2].1);
    crate::lan_panel::migrate(&env, false).unwrap();
    for (name, _, target) in staged {
        assert_eq!(r.read(&name), target);
    }
    assert!(!r.read("/etc/config/ferroos").contains("g100s_port_pending"));
}

#[test]
fn n3_panel_retires_only_stock_missing_lan5_led() {
    for board in ["zte,g100s-17n3", "zte,g100p-17n6"] {
        let r = panel_fixture(board);
        r.write(
            "/etc/config/system",
            "\
config led 'led_lan5'
 option name 'LAN5'
 option trigger 'netdev'
 option sysfs 'green:lan5'
 option dev 'lan5'
 option mode 'link'
config led 'custom'
 option name 'Custom'
 option trigger 'netdev'
 option sysfs 'green:lan5'
 option dev 'lan5'
 option mode 'link'
",
        );
        r.mkdir("/sys/class/leds/green:lan4");
        let e = crate::env::Env::new(r.path());
        crate::reconcile::reconcile_r9_leds(&e).unwrap();
        let sys = r.uci("system");
        assert_eq!(
            sys.section_by_name("led_lan5").is_none(),
            board == "zte,g100s-17n3"
        );
        assert!(sys.section_by_name("custom").is_some());
        assert_eq!(sys.get("led_lan4", "dev"), Some("lan4"));
        if board == "zte,g100s-17n3" {
            assert_eq!(sys.get("led_lan4", "mode"), Some("link"));
        }
        assert!(!crate::reconcile::reconcile_r9_leds(&e).unwrap());
    }
}

#[test]
fn n3_panel_main_only_restored_and_preflight() {
    let r = panel_fixture("zte,g100s-17n3");
    r.write("/tmp/zwrt-config-restored", "ok\n");
    r.write("/etc/config/ferroos", "config migration 'migration'\n option schema_version '14'\n option bootstrap_mode 'fresh'\n");
    let before = r.read("/etc/config/network");
    let old = r.read("/etc/config/zte_iptv");
    r.write(
        "/etc/config/zte_iptv",
        "config iptv 'main'\n list lan_ports 'lan5\n",
    );
    assert!(run_phase(r.path(), Phase::Main).is_err());
    assert_eq!(r.read("/etc/config/network"), before);
    assert_eq!(r.uci("ferroos").get("migration", "g100s_port_layout"), None);
    r.write(
        "/etc/config/zte_iptv",
        &old.replace("option lan_ports", "list lan_ports"),
    );
    run_phase(r.path(), Phase::Main).unwrap();
    assert_eq!(r.uci("zte_iptv").get_list("main", "lan_ports"), ["lan2"]);
    assert_eq!(
        r.uci("network").get_list("zte_iptv_br", "ports"),
        ["lan2", "pon.43", "pon.3990"]
    );
}

#[test]
fn n3_panel_bootargs_vid10_blocks_migration_and_preserves_g100p_leds() {
    // G100P-17N3 (vid=10) booting unified zte,g100s-17n3 image: MUST NEVER permute UCI,
    // even if a stale /proc/device-tree/zte,lan-panel-v1 marker is present!
    let r10 = panel_fixture("zte,g100s-17n3");
    r10.write(
        "/proc/device-tree/chosen/bootargs",
        "console=ttyS0,115200 vid=10 patch=9ff70000\0",
    );
    let net_before = r10.read("/etc/config/network");
    let iptv_before = r10.read("/etc/config/zte_iptv");
    let pon_before = r10.read("/etc/config/pon");
    let e10 = crate::env::Env::new(r10.path());
    assert!(!crate::lan_panel::active(&e10));
    run_phase(r10.path(), Phase::Early).unwrap();
    assert_eq!(r10.read("/etc/config/network"), net_before);
    assert_eq!(r10.read("/etc/config/zte_iptv"), iptv_before);
    assert_eq!(r10.read("/etc/config/pon"), pon_before);
    assert_eq!(
        r10.uci("ferroos").get("migration", "g100s_port_layout"),
        None
    );

    // R9 LED reconciliation on vid=10 preserves green:lan5 and prunes nonexistent green:lan4
    r10.write(
        "/etc/config/system",
        "\
config led 'led_lan4'
 option name 'LAN4'
 option trigger 'netdev'
 option sysfs 'green:lan4'
 option dev 'lan4'
 option mode 'link'
",
    );
    r10.mkdir("/sys/class/leds/green:lan5");
    crate::reconcile::reconcile_r9_leds(&e10).unwrap();
    let sys10 = r10.uci("system");
    assert!(sys10.section_by_name("led_lan4").is_none());
    assert_eq!(sys10.get("led_lan5", "sysfs"), Some("green:lan5"));
    assert_eq!(sys10.get("led_lan5", "dev"), Some("lan5"));
    assert_eq!(sys10.get("led_lan5", "mode"), Some("link"));

    // G100S-17N3 (vid=14) with zte,lan-panel-v1 migrates cleanly as expected
    let r14 = panel_fixture("zte,g100s-17n3");
    r14.write(
        "/proc/device-tree/chosen/bootargs",
        "console=ttyS0,115200 vid=14 patch=9ff70000\0",
    );
    let e14 = crate::env::Env::new(r14.path());
    assert!(crate::lan_panel::active(&e14));
    run_phase(r14.path(), Phase::Early).unwrap();
    assert_eq!(
        r14.uci("zte_iptv").get("main", "lan_ports"),
        Some("lan2")
    );
    assert_eq!(
        r14.uci("ferroos").get("migration", "g100s_port_layout"),
        Some("panel-v1")
    );
}

#[test]
fn uhttpd_s11_and_r7_ensure_ubus_uds_proxy_prefix_idempotently() {
    // 1. Fresh S11 populates both /api and /ubus UDS proxy_prefix
    let r1 = TestRoot::new("uhttpd-s11-ubus");
    r1.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.2.4");
    r1.write(
        "/etc/config/uhttpd",
        "config uhttpd 'main'\n\toption redirect_https '1'\n",
    );
    run_phase(r1.path(), Phase::Main).unwrap();
    let uh1 = r1.uci("uhttpd");
    let prefixes1 = uh1.get_list("main", "proxy_prefix");
    assert!(prefixes1.contains(&"/api=unix:/run/ferro/apid.sock"));
    assert!(prefixes1.contains(&"/ubus=unix:/run/ferro/apid.sock"));

    // 2. Upgraded router where S11 already ran (only /api present): R7 adds /ubus once and stays idempotent
    let r2 = TestRoot::new("uhttpd-r7-ubus");
    r2.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.2.4");
    r2.write(
        "/etc/config/system",
        "config system\n\toption ferro_apid_uhttpd_init '1'\n",
    );
    r2.write(
        "/etc/config/uhttpd",
        "config uhttpd 'main'\n\toption redirect_https '1'\n\tlist proxy_prefix '/api=unix:/run/ferro/apid.sock'\n",
    );
    let env2 = crate::env::Env::new(r2.path());
    assert!(crate::reconcile::reconcile_r7_uhttpd_http_mode(&env2).unwrap());
    let uh2 = r2.uci("uhttpd");
    let prefixes2 = uh2.get_list("main", "proxy_prefix");
    assert!(prefixes2.contains(&"/api=unix:/run/ferro/apid.sock"));
    assert!(prefixes2.contains(&"/ubus=unix:/run/ferro/apid.sock"));
    // Pass 2 is strictly idempotent (zero writes)
    assert!(!crate::reconcile::reconcile_r7_uhttpd_http_mode(&env2).unwrap());
}

#[test]
fn reconcile_r2_prevents_dual_odhcp6c_wan6_and_wan_6_idempotently() {
    let r = TestRoot::new("r2-dual-odhcp6c-guard");
    r.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.5.0");
    r.write(
        "/etc/config/network",
        "config interface 'wan'\n\toption proto 'pppoe'\n\toption device 'pon.41'\n\toption ipv6 'auto'\n\n\
         config interface 'wan6'\n\toption proto 'dhcpv6'\n\toption device '@wan'\n\n\
         config interface 'wan2'\n\toption proto 'pppoe'\n\toption device 'pon.42'\n\toption ipv6 'auto'\n\n\
         config interface 'wan3'\n\toption proto 'pppoe'\n\toption device 'pon.43'\n\toption ipv6 '0'\n\n\
         config interface 'wan3_v6'\n\toption proto 'dhcpv6'\n\toption device '@wan3'\n",
    );
    let env = crate::env::Env::new(r.path());
    assert!(crate::reconcile::reconcile_r2_pon_wan_proto_repair(&env).unwrap());
    let net = r.uci("network");
    assert_eq!(net.get("wan", "ipv6"), Some("1"));
    assert_eq!(net.get("wan2", "ipv6"), Some("auto"));
    assert_eq!(net.get("wan3", "ipv6"), Some("0"));
    // Pass 2 must be strictly idempotent
    assert!(!crate::reconcile::reconcile_r2_pon_wan_proto_repair(&env).unwrap());
}

#[test]
fn wifi_mt7993_hygiene_v651_strips_duplicate_twt_aligns_mu_bf_and_isolates_ath12k() {
    use ferro_common::sha256::Sha256;

    let sha256_hex = |data: &[u8]| -> String {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize_hex()
    };
    let build_manifest = |entries: &[(&str, &[u8])]| -> String {
        let mut out = String::new();
        for (name, bytes) in entries {
            out.push_str(&sha256_hex(bytes));
            out.push_str("  ");
            out.push_str(name);
            out.push('\n');
        }
        out
    };

    // 1. Upgraded G100S router already at schema 14 + v602/v615/v620 done, still carrying
    //    legacy `list hostapd_options 'he_twt_responder=0'` and mismatched MU-beamformer ads.
    let root = TestRoot::new("v651-mt7993-hygiene");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.5.1");
    root.write(
        "/etc/config/ferroos",
        "config migration 'migration'\n\toption schema_version '14'\n\toption last_firmware '6.5.0'\n",
    );
    root.write(
        "/etc/config/system",
        "config system\n\toption hostname 'FerroOS'\n\toption g100s_wifi_lowlat_v213 '1'\n\toption g100s_wifi_uapsd_v507 '1'\n\toption g100s_wifi_clean_v602 '1'\n\toption g100s_wifi_mlo_sec_v615 '1'\n\toption g100s_wifi_mlo_sae_mixed_v620 '1'\n",
    );
    root.mkdir("/sys/class/ieee80211/phy0");

    let live_wireless = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption channel '6'
\toption htmode 'EHT20'
\toption country 'CN'
\toption he_mu_beamformer '1'
\tlist hostapd_options 'he_twt_responder=0'
\tlist hostapd_options 'bss_load_update_period=50'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption channel '36'
\toption htmode 'EHT160'
\toption country 'CN'
\toption background_radar '0'
\tlist hostapd_options 'he_twt_responder=0'

config wifi-iface 'zte_wifi7_mlo'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\tlist device 'radio0'
\tlist device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption ssid 'Ferro7'
\toption encryption 'sae-mixed'
\toption key 'StrongPass99'
\toption ieee80211w '1'
";
    root.write("/etc/config/wireless", live_wireless);

    let orig_backup = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption channel '6'
\toption htmode 'EHT20'
\tlist hostapd_options 'he_twt_responder=0'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption channel '36'
\toption htmode 'EHT160'
\tlist hostapd_options 'he_twt_responder=0'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'Ferro7'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption ssid 'Ferro7'
";
    let aps_backup = "\
config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'Ferro7'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption ssid 'Ferro7'
";
    let owner_show = "\
snapshot.zte_wifi7_mlo=wifi-iface
snapshot.zte_wifi7_mlo.zte_owner='zte-wifi7-v2'
snapshot.zte_wifi7_mlo.ifname='zte-mld0'
snapshot.zte_wifi7_mlo.device='radio0' 'radio1'
snapshot.zte_wifi7_mlo.mode='ap'
snapshot.zte_wifi7_mlo.network='lan'
snapshot.zte_wifi7_mlo.mlo='1'
snapshot.zte_wifi7_mlo.ssid='Ferro7'
snapshot.zte_wifi7_mlo.encryption='sae-mixed'
snapshot.zte_wifi7_mlo.key='StrongPass99'
snapshot.zte_wifi7_mlo.ieee80211w='1'
";
    let enabled_before = format!("{}\n", sha256_hex(live_wireless.as_bytes()));
    let owner_before = format!("{}\n", sha256_hex(owner_show.as_bytes()));
    let manifest_before = build_manifest(&[
        ("original", orig_backup.as_bytes()),
        ("aps", aps_backup.as_bytes()),
        ("enabled", enabled_before.as_bytes()),
        ("owner", owner_before.as_bytes()),
    ]);
    root.write("/etc/config/.zte-wifi7-original/original", orig_backup);
    root.write("/etc/config/.zte-wifi7-original/aps", aps_backup);
    root.write("/etc/config/.zte-wifi7-original/enabled", &enabled_before);
    root.write("/etc/config/.zte-wifi7-original/owner", &owner_before);
    root.write("/etc/config/.zte-wifi7-original/manifest", &manifest_before);

    // Pass 1: migrates to canonical he_twt_responder='0', strips duplicate hostapd_options,
    // aligns MU-beamformer='0', and keeps .zte-wifi7-original manifest cryptographically valid.
    run_phase(root.path(), Phase::Main).unwrap();
    let w = root.uci("wireless");
    assert_eq!(w.get("radio0", "he_twt_responder"), Some("0"));
    assert_eq!(
        w.get_list("radio0", "hostapd_options"),
        vec!["bss_load_update_period=50"]
    );
    assert_eq!(w.get("radio1", "he_twt_responder"), Some("0"));
    assert!(w.get_list("radio1", "hostapd_options").is_empty());
    assert_eq!(w.get("radio1", "hostapd_options"), None);
    for radio in ["radio0", "radio1"] {
        assert_eq!(w.get(radio, "mu_beamformer"), Some("0"));
        assert_eq!(w.get(radio, "he_mu_beamformer"), Some("0"));
        assert_eq!(w.get(radio, "eht_mu_beamformer"), Some("0"));
    }
    let live_raw = root.read("/etc/config/wireless");
    assert!(!live_raw.contains("he_twt_responder=0"), "{live_raw}");
    assert_eq!(
        root.uci("system")
            .get("@system[0]", "g100s_wifi_mt7993_hygiene_v651"),
        Some("1")
    );

    // Verify MLO backup snapshot is healed and manifest remains 100% intact.
    let orig_after = fs::read(root.join("/etc/config/.zte-wifi7-original/original")).unwrap();
    let aps_after = fs::read(root.join("/etc/config/.zte-wifi7-original/aps")).unwrap();
    let enabled_after = fs::read(root.join("/etc/config/.zte-wifi7-original/enabled")).unwrap();
    let owner_after = fs::read(root.join("/etc/config/.zte-wifi7-original/owner")).unwrap();
    let manifest_after = root.read("/etc/config/.zte-wifi7-original/manifest");
    let orig_str = String::from_utf8_lossy(&orig_after);
    assert!(!orig_str.contains("he_twt_responder=0"), "{orig_str}");
    assert!(orig_str.contains("option he_twt_responder '0'"), "{orig_str}");
    assert!(orig_str.contains("option mu_beamformer '0'"), "{orig_str}");
    assert!(orig_str.contains("option he_mu_beamformer '0'"), "{orig_str}");
    assert!(orig_str.contains("option eht_mu_beamformer '0'"), "{orig_str}");
    assert_eq!(
        String::from_utf8_lossy(&enabled_after).trim(),
        sha256_hex(live_raw.as_bytes())
    );
    assert_eq!(
        manifest_after,
        build_manifest(&[
            ("original", &orig_after),
            ("aps", &aps_after),
            ("enabled", &enabled_after),
            ("owner", &owner_after),
        ])
    );

    // Pass 2: strictly idempotent (byte-for-byte unchanged)
    run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(root.read("/etc/config/wireless"), live_raw);

    // Pass 3: strict one-shot — future explicit user opt-in is never overwritten!
    let mut w_optin = root.uci("wireless");
    w_optin.set("radio1", "he_twt_responder", "1");
    w_optin.set("radio1", "he_mu_beamformer", "1");
    w_optin.save_if_dirty().unwrap();
    run_phase(root.path(), Phase::Main).unwrap();
    let w_after = root.uci("wireless");
    assert_eq!(w_after.get("radio1", "he_twt_responder"), Some("1"));
    assert_eq!(w_after.get("radio1", "he_mu_beamformer"), Some("1"));

    // 2. ath12k (G7715V5) upgrade isolation: NEVER touches wireless or stamps mt7993 sentinel!
    let ath = TestRoot::new("v651-ath12k-isolation");
    ath.setup_board("zte,g7715v5", MTD_UNIFIED_20, 449_536, 98_304, "6.5.1");
    ath.write(
        "/etc/config/ferroos",
        "config migration 'migration'\n\toption schema_version '14'\n\toption last_firmware '6.5.0'\n",
    );
    ath.write(
        "/etc/config/system",
        "config system\n\toption hostname 'FerroOS'\n\toption g100s_wifi_mlo_sec_v615 '1'\n\toption g100s_wifi_mlo_sae_mixed_v620 '1'\n",
    );
    ath.mkdir("/sys/class/ieee80211/phy0");
    let ath_wireless = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption channel '6'
\toption htmode 'EHT20'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption channel '36'
\toption htmode 'EHT160'
";
    ath.write("/etc/config/wireless", ath_wireless);
    run_phase(ath.path(), Phase::Main).unwrap();
    assert_eq!(ath.read("/etc/config/wireless"), ath_wireless);
    assert_eq!(
        ath.uci("system")
            .get("@system[0]", "g100s_wifi_mt7993_hygiene_v651"),
        None
    );
}

#[test]
fn r12_f7005_cpufreq_migrates_old_default_once_and_preserves_user_choice() {
    const MTD: &str = "\
dev:    size   erasesize  name
mtd0: 00300000 00020000 \"u-boot\"
mtd1: 00200000 00020000 \"others\"
mtd2: 00200000 00020000 \"parameter tags\"
mtd3: 01000000 00020000 \"kernel\"
mtd4: 0e900000 00020000 \"ubi\"
";

    // 1. Untouched old default (performance/500000/1200000, migration markers set)
    //    upgrades once to schedutil/500000/1000000 and becomes a no-op afterwards.
    let root = TestRoot::new("r12-f7005-old-default");
    root.setup_board("zte,f7005mv3", MTD, 482_752, 0, "6.1.1");
    root.write(
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'performance'\n\toption minfreq '500000'\n\toption maxfreq '1200000'\n\toption zwrt_gov_migrated '1'\n\toption ferro40_gov_migrated '1'\n\toption zwrt_maxfreq_migrated '1'\n",
    );
    let env = crate::env::Env::new(root.path());
    assert!(crate::reconcile::reconcile_r12_f7005_cpufreq_default(&env).unwrap());
    let cf = root.uci("cpufreq");
    assert_eq!(cf.get("@cpufreq[0]", "governor"), Some("schedutil"));
    assert_eq!(cf.get("@cpufreq[0]", "minfreq"), Some("500000"));
    assert_eq!(cf.get("@cpufreq[0]", "maxfreq"), Some("1000000"));
    assert_eq!(
        cf.get("@cpufreq[0]", "f7005_schedutil_default"),
        Some("1")
    );
    assert!(!crate::reconcile::reconcile_r12_f7005_cpufreq_default(&env).unwrap());
    let _ = fs::remove_dir_all(root.path());

    // 2. A user-customized config (here maxfreq 900000) is never clobbered; the
    //    reconciler only records the one-time marker.
    let root2 = TestRoot::new("r12-f7005-custom");
    root2.setup_board("zte,f7005mv3", MTD, 482_752, 0, "6.1.1");
    root2.write(
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'performance'\n\toption minfreq '500000'\n\toption maxfreq '900000'\n",
    );
    let env2 = crate::env::Env::new(root2.path());
    assert!(crate::reconcile::reconcile_r12_f7005_cpufreq_default(&env2).unwrap());
    let cf2 = root2.uci("cpufreq");
    assert_eq!(cf2.get("@cpufreq[0]", "governor"), Some("performance"));
    assert_eq!(cf2.get("@cpufreq[0]", "maxfreq"), Some("900000"));
    assert_eq!(
        cf2.get("@cpufreq[0]", "f7005_schedutil_default"),
        Some("1")
    );
    assert!(!crate::reconcile::reconcile_r12_f7005_cpufreq_default(&env2).unwrap());
    let _ = fs::remove_dir_all(root2.path());

    // 3. Non-F7005 boards are never touched.
    let root3 = TestRoot::new("r12-g100-untouched");
    root3.setup_board("zte,g100s-17n3", MTD, 524_288, 102_400, "6.1.1");
    root3.write(
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'performance'\n\toption minfreq '500000'\n\toption maxfreq '1200000'\n",
    );
    let env3 = crate::env::Env::new(root3.path());
    assert!(!crate::reconcile::reconcile_r12_f7005_cpufreq_default(&env3).unwrap());
    let cf3 = root3.uci("cpufreq");
    assert_eq!(cf3.get("@cpufreq[0]", "governor"), Some("performance"));
    assert_eq!(cf3.get("@cpufreq[0]", "maxfreq"), Some("1200000"));
    assert_eq!(cf3.get("@cpufreq[0]", "f7005_schedutil_default"), None);
    let _ = fs::remove_dir_all(root3.path());
}
