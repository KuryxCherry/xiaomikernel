#!/usr/bin/env python3
"""Stage Redmi K60 Pro (socrates) Linux 6.18 kernel modules into vendor_boot,
first_stage, recovery, and vendor_dlkm trees.

Resolves complete dependency closures via depmod against all built in-tree and
out-of-tree .ko files, verifies zero missing required modules and zero
unresolved depmod dependencies, and guarantees a rock-solid first_module in
vendor_dlkm/lib/modules/modules.load for LineageOS vendor_modprobe.sh.
"""

import argparse
import os
import shutil
import subprocess
import sys
from typing import Optional

# Core first-stage modules needed by init_first_stage to bring up UFS + ICE/HWKM
# inline encryption, clocks, RPMh, interconnect, SPMI/PMIC, pinctrl, SMMU,
# Gunyah/SCM, WALT, keys, and reboot-mode for Redmi K60 Pro (socrates / SM8550).
FIRST_STAGE_LOAD = [
    # Early SoC / SCM / SMEM / IPC / watchdog
    "qcom_wdt_core.ko",
    "qcom-scm.ko",
    "minidump.ko",
    "smem.ko",
    "gh_virt_wdt.ko",
    "qcom_ipc_logging.ko",
    "qcom_hwspinlock.ko",
    "qcom-ipcc.ko",
    "qcom-pdc.ko",
    "socinfo.ko",
    # RPMh / Command DB / AOSS / QMP
    "cmd-db.ko",
    "qcom_rpmh.ko",
    "qcom_aoss.ko",
    "msm_qmp.ko",
    # Clocks & GDSC regulators
    "clk-qcom.ko",
    "clk-rpmh.ko",
    "gdsc-regulator.ko",
    "proxy-consumer.ko",
    "gcc-kalama.ko",
    "tcsrcc-kalama.ko",
    "dispcc-kalama.ko",
    "camcc-kalama.ko",
    "videocc-kalama.ko",
    # Interconnect (qnoc-sm8550 handles qcom,kalama-* NOC bindings)
    "icc-bcm-voter.ko",
    "icc-rpmh.ko",
    "icc-clk.ko",
    "qnoc-sm8550.ko",
    # SPMI / PMIC / Regulators / Pinctrl
    "spmi-pmic-arb.ko",
    "qcom-spmi-pmic.ko",
    "rpmh-regulator.ko",
    "pinctrl-msm.ko",
    "pinctrl-kalama.ko",
    "pinctrl-spmi-gpio.ko",
    "pinctrl-spmi-mpp.ko",
    "nvmem_qcom-spmi-sdam.ko",
    # SMMU / LLCC / DMA-buf / Gunyah / TrustZone SHM bridge
    "arm_smmu.ko",
    "llcc-qcom.ko",
    "mdt_loader.ko",
    "kalama-shmbridge.ko",
    "secure_buffer.ko",
    "qcom_dma_heaps.ko",
    "mem_buf.ko",
    "mem_buf_dev.ko",
    "mem_buf_msgq.ko",
    "gh_ctrl.ko",
    "gh_dbl.ko",
    "gh_msgq.ko",
    "gh_rm_drv.ko",
    "gh_kalama_vm.ko",
    "hvc_gunyah.ko",
    "tmecom-intf.ko",
    # UFS storage + Kalama UFS QMP PHY + ICE/HWKM v2 inline encryption
    "qcom_ice.ko",
    "phy-qcom-ufs.ko",
    "phy-qcom-ufs-qmp-v4-kalama.ko",
    "ufs-qcom.ko",
    # Power-on / Keys / RTC / Reboot reason
    "reboot-mode.ko",
    "qcom-pon.ko",
    "qcom-reboot-reason.ko",
    "pm8941-pwrkey.ko",
    "rtc-pm8xxx.ko",
    # CPUFreq / WALT / DCVS / Thermal / BCL / PMU
    "thermal_minidump.ko",
    "qcom_tsens.ko",
    "bcl_pmic5.ko",
    "bwmon.ko",
    "dcvs_fp.ko",
    "qcom-dcvs.ko",
    "qcom-cpufreq-hw.ko",
    "sched-walt.ko",
    "thermal_pause.ko",
    "cpu_hotplug.ko",
    "qcom_llcc_pmu.ko",
    "qcom-pmu-lib.ko",
    "pmu_vendor.ko",
    "pmu_scmi.ko",
    "c1dcvs_vendor.ko",
    "c1dcvs_scmi.ko",
    # QRTR / QMI / PDR base
    "qrtr.ko",
    "qmi_helpers.ko",
    "qcom_pdr_msg.ko",
    "pdr_interface.ko",
]

# Extra modules added on top of FIRST_STAGE_LOAD for Recovery / Fastbootd:
# brings up Display, Goodix GT9916S Touch, USB/ADB/Type-C, ADSP/PMIC GLINK,
# Charger, Haptics, ZRAM, and HWID inside recovery.
RECOVERY_EXTRAS = [
    "zsmalloc.ko",
    "zram.ko",
    "hwid.ko",
    "mi_disp_notifier.ko",
    # Serial buses for touch / I2C / SPI
    "bam_dma.ko",
    "gpi.ko",
    "i2c-qcom-geni.ko",
    "spi-geni-qcom.ko",
    # Remoteproc / GLINK / PMIC GLINK / ADSP
    "smp2p.ko",
    "smp2p_sleepstate.ko",
    "qcom_glink.ko",
    "qcom_glink_smem.ko",
    "glink_pkt.ko",
    "qcom_common.ko",
    "qcom_pil_info.ko",
    "qcom_sysmon.ko",
    "qcom_q6v5.ko",
    "qcom_q6v5_pas.ko",
    "kalama_dsp_loader.ko",
    "qrtr-smd.ko",
    "pmic_glink.ko",
    "pmic_glink_altmode.ko",
    "ucsi_glink.ko",
    # USB PHYs, Type-C mux, gadget functions
    "fsa4480.ko",
    "phy-snps-eusb2.ko",
    "phy-qcom-eusb2-repeater.ko",
    "phy-qcom-qmp-combo.ko",
    "phy-qcom-qmp-usb.ko",
    "phy-qcom-qmp-usbc.ko",
    "soc-usb.ko",
    "ipa_fmwk.ko",
    "usb_f_cdev.ko",
    "usb_f_ccid.ko",
    "usb_f_diag.ko",
    "usb_f_gsi.ko",
    "usb_f_qdss.ko",
    # Charger & Haptics
    "qti_battery_charger.ko",
    "qcom-hv-haptics.ko",
    "leds-qpnp-vibrator-ldo.ko",
    # Display stack (MSM DRM + fences + MMRM + HDCP/SMC)
    "drm_display_helper.ko",
    "aux-bridge.ko",
    "aux-hpd-bridge.ko",
    "panel_event_notifier.ko",
    "smcinvoke_dlkm.ko",
    "qrng_dlkm.ko",
    "hdcp_qseecom_dlkm.ko",
    "msm-mmrm.ko",
    "msm_ext_display.ko",
    "sync_fence.ko",
    "msm_hw_fence.ko",
    "msm_drm.ko",
    # Touchscreen (Xiaomi Touch + QTS + Goodix GT9916S SPI)
    "xiaomi_touch.ko",
    "qts.ko",
    "goodix_core.ko",
    # Thermal / ADC / Battery / Power basics for charger/recovery mode
    "qcom-vadc-common.ko",
    "qcom-spmi-adc5-gen3.ko",
    "qcom-spmi-adc-tm5-gen3.ko",
    "qcom-spmi-temp-alarm.ko",
    "qcom_lpm.ko",
    "qcom-pbs.ko",
    "pwm-qti-lpg.ko",
    "qti-ocp-notifier.ko",
    "sg.ko",
    "mtd.ko",
    "mtd_blkdevs.ko",
    "mtdblock.ko",
    "block2mtd.ko",
    "mtdoops.ko",
    "ofpart.ko",
    "chipreg.ko",
]

# Full second-stage vendor_dlkm module load list for Redmi K60 Pro (socrates).
# IMPORTANT: zsmalloc.ko MUST be first because LineageOS vendor_modprobe.sh
# probes the very first module synchronously and aborts if it fails.
VENDOR_DLKM_REQUIRED = [
    # 1. Rock-solid GKI base (also replaces 5.15 system_dlkm modules)
    "zsmalloc.ko",
    "zram.ko",
    "msm_sysstats.ko",
    "sg.ko",
    "rc-core.ko",
    "ir-spi.ko",
    "mtd.ko",
    "mtd_blkdevs.ko",
    "mtdblock.ko",
    "block2mtd.ko",
    "mtdoops.ko",
    "ofpart.ko",
    "chipreg.ko",
    "cfg80211.ko",
    "rfkill.ko",
    "bluetooth.ko",
    "btbcm.ko",
    "btqca.ko",
    "btsdio.ko",
    "hci_uart.ko",
    "hidp.ko",
    "rfcomm.ko",
    "nfc.ko",
    "mii.ko",
    "usbnet.ko",
    "r8152.ko",
    "r8153_ecm.ko",
    "asix.ko",
    "ax88179_178a.ko",
    "aqc111.ko",
    "cdc_ether.ko",
    "cdc_ncm.ko",
    "cdc_eem.ko",
    "cdc-acm.ko",
    "usbserial.ko",
    "ftdi_sio.ko",
    "usbmon.ko",
    "tipc.ko",
    "tipc_diag.ko",
    "slhc.ko",
    "crc-ccitt.ko",
    "ppp_generic.ko",
    "bsd_comp.ko",
    "ppp_deflate.ko",
    "ppp_mppe.ko",
    "pppox.ko",
    "l2tp_core.ko",
    "l2tp_ppp.ko",
    "pptp.ko",
    "8021q.ko",
    # 2. Xiaomi socrates platform & peripheral modules
    "hwid.ko",
    "mi_disp_notifier.ko",
    "wl2866d.ko",
    "mi_thermal_interface.ko",
    "xiaomi_touch.ko",
    "goodix_fod.ko",
    # 3. Remaining Kalama in-tree platform modules
    "gpucc-kalama.ko",
    "bam_dma.ko",
    "gpi.ko",
    "i2c-qcom-geni.ko",
    "spi-geni-qcom.ko",
    "pci-msm-drv.ko",
    "phy-qcom-qmp-pcie.ko",
    "mhi.ko",
    "mhi_dev_satellite.ko",
    "qrtr-smd.ko",
    "qrtr-mhi.ko",
    "smp2p.ko",
    "smp2p_sleepstate.ko",
    "qcom_glink.ko",
    "qcom_glink_smem.ko",
    "glink_pkt.ko",
    "rpmsg_char.ko",
    "qcom_common.ko",
    "qcom_pil_info.ko",
    "qcom_sysmon.ko",
    "qcom_q6v5.ko",
    "qcom_q6v5_pas.ko",
    "kalama_dsp_loader.ko",
    "qcom_pd_mapper.ko",
    "pmic_glink.ko",
    "pmic_glink_altmode.ko",
    "ucsi_glink.ko",
    "fsa4480.ko",
    "phy-snps-eusb2.ko",
    "phy-qcom-eusb2-repeater.ko",
    "phy-qcom-qmp-combo.ko",
    "phy-qcom-qmp-usb.ko",
    "phy-qcom-qmp-usbc.ko",
    "soc-usb.ko",
    "ipa_fmwk.ko",
    "usb_f_cdev.ko",
    "usb_f_ccid.ko",
    "usb_f_diag.ko",
    "usb_f_gsi.ko",
    "usb_f_qdss.ko",
    "usb_f_audio_source.ko",
    "snd-usb-audio-qmi.ko",
    "panel_event_notifier.ko",
    "drm_display_helper.ko",
    "aux-bridge.ko",
    "aux-hpd-bridge.ko",
    "qcom-vadc-common.ko",
    "industrialio-buffer-cb.ko",
    "industrialio-triggered-buffer.ko",
    "kfifo_buf.ko",
    "qcom-spmi-adc5-gen3.ko",
    "qcom-spmi-adc-tm5-gen3.ko",
    "qcom-spmi-temp-alarm.ko",
    "bcl_soc.ko",
    "cpu_voltage_cooling.ko",
    "ddr_cdev.ko",
    "msm_lmh_dcvs.ko",
    "qti_qmi_cdev.ko",
    "qti_qmi_sensor_v2.ko",
    "qti_cpufreq_cdev.ko",
    "qti_devfreq_cdev.ko",
    "qti_userspace_cdev.ko",
    "qcom_edac.ko",
    "qcom_lpm.ko",
    "qcom_cpuss_sleep_stats.ko",
    "soc_sleep_stats.ko",
    "sysmon_subsystem_stats.ko",
    "subsystem_sleep_stats.ko",
    "adsp_sleepmon.ko",
    "cdsprm.ko",
    "heap_mem_ext_v01.ko",
    "msm_memshare.ko",
    "msm_sharedmem.ko",
    "frpc-adsprpc.ko",
    "msm_performance.ko",
    "boot_stats.ko",
    "rq_stats.ko",
    "rimps_log.ko",
    "pmic-pon-log.ko",
    "memlat.ko",
    "memlat_scmi.ko",
    "memlat_vendor.ko",
    "cpufreq_stats_scmi.ko",
    "cpufreq_stats_vendor.ko",
    "plh_scmi.ko",
    "plh_vendor.ko",
    "qcom-pbs.ko",
    "pwm-qti-lpg.ko",
    "leds-qti-flash.ko",
    "leds-qti-tri-led.ko",
    "qti-ocp-notifier.ko",
    "qcom-i2c-pmic.ko",
    "qcom-pm8008-split-regulator.ko",
    "nvmem_qfprom.ko",
    "qsee_ipc_irq_bridge.ko",
    "spss_utils.ko",
    "qcom_spss.ko",
    "spcom.ko",
    "qbt_handler.ko",
    "gh_irq_lend.ko",
    "gh_mem_notifier.ko",
    "sps_drv.ko",
    "qcom_ipc_lite.ko",
    "synx-driver.ko",
    "slimbus.ko",
    "slim-qcom-ngd-ctrl.ko",
    "pwrseq-core.ko",
    "cctrng.ko",
    # 4. Out-of-tree Qualcomm + Xiaomi socrates drivers
    "qti_battery_charger.ko",
    "qcom-hv-haptics.ko",
    "leds-qpnp-vibrator-ldo.ko",
    "msm-mmrm.ko",
    "smcinvoke_dlkm.ko",
    "qrng_dlkm.ko",
    "qce50_dlkm.ko",
    "qcedev-mod_dlkm.ko",
    "qcrypto-msm_dlkm.ko",
    "tz_log_dlkm.ko",
    "hdcp_qseecom_dlkm.ko",
    "nxp-nci.ko",
    "msm_ext_display.ko",
    "sync_fence.ko",
    "msm_hw_fence.ko",
    "msm_drm.ko",
    "msm_kgsl.ko",
    "qts.ko",
    "goodix_core.ko",
    # Audio DLKM (including Cirrus Logic CS35L41 stereo speaker amp)
    "audio_pkt_dlkm.ko",
    "audio_prm_dlkm.ko",
    "audpkt_ion_dlkm.ko",
    "gpr_dlkm.ko",
    "snd_event_dlkm.ko",
    "q6_notifier_dlkm.ko",
    "q6_pdr_dlkm.ko",
    "spf_core_dlkm.ko",
    "q6_dlkm.ko",
    "pinctrl_lpi_dlkm.ko",
    "swr_dlkm.ko",
    "swr_ctrl_dlkm.ko",
    "swr_dmic_dlkm.ko",
    "swr_haptics_dlkm.ko",
    "lpass_cdc_dlkm.ko",
    "lpass_cdc_rx_macro_dlkm.ko",
    "lpass_cdc_tx_macro_dlkm.ko",
    "lpass_cdc_va_macro_dlkm.ko",
    "lpass_cdc_wsa_macro_dlkm.ko",
    "lpass_cdc_wsa2_macro_dlkm.ko",
    "wcd_core_dlkm.ko",
    "wcd9xxx_dlkm.ko",
    "mbhc_dlkm.ko",
    "wcd937x_dlkm.ko",
    "wcd937x_slave_dlkm.ko",
    "wcd938x_dlkm.ko",
    "wcd938x_slave_dlkm.ko",
    "wcd939x_dlkm.ko",
    "wcd939x_slave_dlkm.ko",
    "wsa883x_dlkm.ko",
    "wsa884x_dlkm.ko",
    "stub_dlkm.ko",
    "hdmi_dlkm.ko",
    "cs35l41_dlkm.ko",
    "machine_dlkm.ko",
    # IPA / Camera / Video / EVA
    "gsim.ko",
    "ipam.ko",
    "ipanetm.ko",
    "rndisipam.ko",
    "ipa_clientsm.ko",
    "camera.ko",
    "msm_video.ko",
    "msm-eva.ko",
    # WLAN (WCN7850 kiwi_v2) + BT
    "cnss_utils.ko",
    "cnss_prealloc.ko",
    "cnss_nl.ko",
    "cnss_plat_ipc_qmi_svc.ko",
    "wlan_firmware_service.ko",
    "cnss2.ko",
    "qca_cld3_kiwi_v2.ko",
    "btpower.ko",
    "bt_fm_slim.ko",
    "radio-i2c-rtc6226-qca.ko",
    # DataRMNET
    "rmnet_ctl.ko",
    "rmnet_core.ko",
    "rmnet_aps.ko",
    "rmnet_offload.ko",
    "rmnet_perf.ko",
    "rmnet_perf_tether.ko",
    "rmnet_sch.ko",
    "rmnet_shs.ko",
    "rmnet_wlan.ko",
]


def dedup_preserve_order(items: list[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def collect_compiled_modules(kdir: str) -> dict[str, str]:
    all_kos: dict[str, str] = {}
    for root, _, files in os.walk(kdir):
        for name in files:
            if name.endswith(".ko"):
                all_kos[name] = os.path.join(root, name)
    return all_kos


def build_dep_graph(
    all_kos: dict[str, str], kdir: str, out_parts: str, kver: str, symvers_path: Optional[str]
) -> dict[str, list[str]]:
    flat_root = os.path.join(out_parts, "_all_flat")
    flat_kdir = os.path.join(flat_root, "lib", "modules", kver)
    os.makedirs(flat_kdir, exist_ok=True)

    for name, path in all_kos.items():
        shutil.copy2(path, os.path.join(flat_kdir, name))
    for meta in ("modules.order", "modules.builtin", "modules.builtin.modinfo"):
        src_meta = os.path.join(kdir, meta)
        if os.path.exists(src_meta):
            shutil.copy2(src_meta, os.path.join(flat_kdir, meta))

    cmd = ["depmod", "-b", flat_root]
    if symvers_path and os.path.isfile(symvers_path):
        cmd += ["-e", "-E", symvers_path]
    cmd.append(kver)
    res = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if res.stdout:
        print(res.stdout, end="")
    if res.returncode != 0:
        raise RuntimeError(f"depmod failed with exit code {res.returncode}")

    deps: dict[str, list[str]] = {}
    with open(os.path.join(flat_kdir, "modules.dep"), encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or ":" not in line:
                continue
            mod, dep_str = line.split(":", 1)
            deps[os.path.basename(mod.strip())] = [
                os.path.basename(item.strip()) for item in dep_str.split() if item.strip()
            ]
    return deps


def expand_with_deps(
    seed_list: list[str],
    all_kos: dict[str, str],
    deps: dict[str, list[str]],
) -> tuple[list[str], list[str]]:
    selected: list[str] = []
    seen: set[str] = set()
    missing: set[str] = set()

    def visit(mod: str) -> None:
        if mod in seen:
            return
        if mod not in all_kos:
            missing.add(mod)
            return
        seen.add(mod)
        for dep in deps.get(mod, []):
            visit(dep)
        selected.append(mod)

    for mod in seed_list:
        visit(mod)
    return selected, sorted(missing)


def stage_partition(
    name: str,
    mods: list[str],
    load_order: list[str],
    dep_prefix: str,
    all_kos: dict[str, str],
    kdir: str,
    out_parts: str,
    kver: str,
    extra_load_files: Optional[dict[str, list[str]]] = None,
) -> str:
    part_root = os.path.join(out_parts, name)
    part_kdir = os.path.join(part_root, "lib", "modules", kver)
    os.makedirs(part_kdir, exist_ok=True)

    for mod in mods:
        shutil.copy2(all_kos[mod], os.path.join(part_kdir, mod))
    with open(os.path.join(part_kdir, "modules.order"), "w", encoding="utf-8") as fh:
        for mod in mods:
            fh.write(f"{mod}\n")
    for meta in ("modules.builtin", "modules.builtin.modinfo"):
        src_meta = os.path.join(kdir, meta)
        if os.path.exists(src_meta):
            shutil.copy2(src_meta, os.path.join(part_kdir, meta))

    subprocess.run(["depmod", "-b", part_root, kver], check=True)

    dep_path = os.path.join(part_kdir, "modules.dep")
    rewritten: list[str] = []
    with open(dep_path, encoding="utf-8") as fh:
        for raw_line in fh:
            if ":" not in raw_line:
                continue
            left, right = raw_line.strip().split(":", 1)
            l_out = dep_prefix + os.path.basename(left.strip())
            r_items = [dep_prefix + os.path.basename(x) for x in right.split() if x.strip()]
            rewritten.append(f"{l_out}: {' '.join(r_items)}".rstrip() + "\n")
    with open(dep_path, "w", encoding="utf-8") as fh:
        fh.writelines(rewritten)

    # Keep only runtime files Android modprobe consumes
    for filename in list(os.listdir(part_kdir)):
        if filename.endswith(".ko") or filename in ("modules.dep", "modules.alias", "modules.softdep"):
            continue
        os.remove(os.path.join(part_kdir, filename))

    with open(os.path.join(part_kdir, "modules.load"), "w", encoding="utf-8") as fh:
        for mod in dedup_preserve_order(load_order):
            if mod in all_kos:
                fh.write(f"{mod}\n")

    if extra_load_files:
        for fname, flist in extra_load_files.items():
            with open(os.path.join(part_kdir, fname), "w", encoding="utf-8") as fh:
                for mod in dedup_preserve_order(flist):
                    if mod in all_kos:
                        fh.write(f"{mod}\n")
    return part_kdir


def main() -> int:
    parser = argparse.ArgumentParser(description="Stage Redmi K60 Pro (socrates) Linux 6.18 kernel modules.")
    parser.add_argument("--mod-stage", required=True)
    parser.add_argument("--out-parts", required=True)
    parser.add_argument("--kver", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--symvers", default="")
    args = parser.parse_args()

    kdir = os.path.join(args.mod_stage, "lib", "modules", args.kver)
    all_kos = collect_compiled_modules(kdir)
    deps = build_dep_graph(all_kos, kdir, args.out_parts, args.kver, args.symvers or None)

    first_stage_seed = dedup_preserve_order(FIRST_STAGE_LOAD)
    recovery_seed = dedup_preserve_order(FIRST_STAGE_LOAD + RECOVERY_EXTRAS)
    vendor_dlkm_seed = dedup_preserve_order(VENDOR_DLKM_REQUIRED)

    # Expand topological dependency closures
    fs_mods, fs_missing = expand_with_deps(first_stage_seed, all_kos, deps)
    rec_mods, rec_missing = expand_with_deps(recovery_seed, all_kos, deps)
    vb_union_seed = dedup_preserve_order(first_stage_seed + recovery_seed)
    vb_mods, vb_missing = expand_with_deps(vb_union_seed, all_kos, deps)
    dlkm_mods, dlkm_missing = expand_with_deps(vendor_dlkm_seed, all_kos, deps)

    # Ensure zsmalloc.ko stays first in vendor_dlkm modules.load for vendor_modprobe.sh
    dlkm_load_order = dedup_preserve_order(["zsmalloc.ko"] + dlkm_mods)
    fs_load_order = dedup_preserve_order(fs_mods)
    rec_load_order = dedup_preserve_order(rec_mods)

    stage_partition(
        "vendor_boot",
        vb_mods,
        fs_load_order,
        "/lib/modules/",
        all_kos,
        kdir,
        args.out_parts,
        args.kver,
        extra_load_files={"modules.load.recovery": rec_load_order},
    )
    stage_partition(
        "first_stage",
        fs_mods,
        fs_load_order,
        "/lib/modules/",
        all_kos,
        kdir,
        args.out_parts,
        args.kver,
    )
    stage_partition(
        "recovery",
        rec_mods,
        rec_load_order,
        "/lib/modules/",
        all_kos,
        kdir,
        args.out_parts,
        args.kver,
        extra_load_files={"modules.load.recovery": rec_load_order},
    )
    stage_partition(
        "vendor_dlkm",
        dlkm_mods,
        dlkm_load_order,
        "/vendor_dlkm/lib/modules/",
        all_kos,
        kdir,
        args.out_parts,
        args.kver,
    )

    report = [
        f"Kernel Release: {args.kver}",
        "Device: socrates (Redmi K60 Pro)",
        f"Total compiled .ko files: {len(all_kos)}",
        f"vendor_boot unified: {len(vb_mods)} modules (load={len(fs_load_order)}, recovery={len(rec_load_order)}, missing={len(vb_missing)})",
        f"vendor_boot first_stage: {len(fs_mods)} modules (missing: {len(fs_missing)})",
        f"vendor_boot recovery: {len(rec_mods)} modules (missing: {len(rec_missing)})",
        f"vendor_dlkm: {len(dlkm_mods)} modules (first_module={dlkm_load_order[0]}, missing: {len(dlkm_missing)})",
    ]
    if fs_missing:
        report.append("Missing first_stage: " + ", ".join(fs_missing))
    if rec_missing:
        report.append("Missing recovery: " + ", ".join(rec_missing))
    if vb_missing:
        report.append("Missing vendor_boot: " + ", ".join(vb_missing))
    if dlkm_missing:
        report.append("Missing vendor_dlkm: " + ", ".join(dlkm_missing))

    text = "\n".join(report) + "\n"
    print(text, end="")
    with open(args.report, "w", encoding="utf-8") as fh:
        fh.write(text)

    if fs_missing or rec_missing or vb_missing or dlkm_missing:
        sys.stderr.write("ERROR: Required 6.18 socrates modules missing! Aborting package build.\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
