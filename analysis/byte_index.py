#!/usr/bin/env python3
"""Locate every unpacked byte of 1.1.0.90 by evidence, not by guessed function."""
import argparse
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from map_firmware import DIGEST, MAIN_LITERAL_POOL, inventory, walk_contexts

# Each annotation is half-open and backed by the named project report.
# IDs are stable references; later passes can add precise, disjoint ranges.
ANNOTATIONS = [
    (0x002144, 0x002148, "ram1-rom-table-fill-selector", "ram1-utilities.md"),
    (0x002150, 0x002154, "ram1-rom-table-copy-selector", "ram1-utilities.md"),
    (0x00274c, 0x002758, "ram1-flash-geometry-literals", "ram1-utilities.md"),
    (0x0027c8, 0x0027d8, "ram1-flash-mapped-alignment-literals", "ram1-utilities.md"),
    (0x002848, 0x002854, "ram1-flash-info-copy-literals", "ram1-utilities.md"),
    (0x002d48, 0x002d4c, "ram1-flash-cached-size-literal", "ram1-utilities.md"),
    (0x0047f4, 0x004810, "ram1-cp-job-registration-literals", "ram1-utilities.md"),
    (0x0048b0, 0x0048b8, "ram1-cp-job-teardown-literals", "ram1-utilities.md"),
    (0x004914, 0x004920, "ram1-cp-job-notify-literals", "ram1-utilities.md"),
    (0x004de4, 0x004e20, "ram1-elevoc-init-literals", "ram1-audio.md"),
    (0x004e40, 0x004e44, "ram1-elevoc-process-literal", "ram1-audio.md"),
    (0x004e80, 0x004e90, "ram1-elevoc-release-literals", "ram1-audio.md"),
    (0x008d34, 0x008d38, "ram1-timebase-hz-read-literal", "ram1-audio.md"),
    (0x008d40, 0x008d44, "ram1-timebase-quarter-hz-read-literal", "ram1-audio.md"),
    (0x008e68, 0x008e6c, "ram1-system-counter-base-literal", "ram1-audio.md"),
    (0x008e90, 0x008e94, "ram1-fast-counter-base-literal", "ram1-audio.md"),
    (0x008ee0, 0x008ee4, "ram1-system-counter-wait-literal", "ram1-audio.md"),
    (0x008f54, 0x008f60, "ram1-fast-counter-wait-literals", "ram1-audio.md"),
    (0x009140, 0x009144, "ram1-system-counter-rate-literal", "ram1-audio.md"),
    (0x009180, 0x00918c, "ram1-ms-to-system-ticks-literals", "ram1-audio.md"),
    (0x0091e8, 0x0091f4, "ram1-us-to-system-ticks-literals", "ram1-audio.md"),
    (0x009228, 0x009230, "ram1-system-ticks-to-ms-literals", "ram1-audio.md"),
    (0x009f28, 0x009f3f, "ram1-elevoc-module-name", "ram1-audio.md"),
    (0x009f40, 0x009f5a, "ram1-elevoc-module-missing", "ram1-audio.md"),
    (0x009f5c, 0x009f76, "ram1-elevoc-module-diagnostic", "ram1-audio.md"),
    (0x009f78, 0x009fab, "ram1-elevoc-init-error", "ram1-audio.md"),
    (0x009fac, 0x009fce, "ram1-elevoc-init-success", "ram1-audio.md"),
    (0x009fd0, 0x009ff1, "ram1-elevoc-param-diagnostic", "ram1-audio.md"),
    (0x009ff4, 0x00a032, "ram1-elevoc-param-error", "ram1-audio.md"),
    (0x00a034, 0x00a04d, "ram1-elevoc-loaded-diagnostic", "ram1-audio.md"),
    (0x00a050, 0x00a06f, "ram1-elevoc-final-initialized", "ram1-audio.md"),
    (0x00a070, 0x00a08c, "ram1-elevoc-release-diagnostic", "ram1-audio.md"),
    (0x00a568, 0x00a598, "ram1-flash-alias-base-table", "ram1-utilities.md"),
    (0x00b598, 0x00b5a0, "ram1-initial-clock-rate-pair", "ram1-audio.md"),
    (0x00eca8, 0x00ecc8, "ram2-format-output-literals", "ram2-map.md"),
    (0x00ede8, 0x00ee40, "ram2-format-output-dispatch", "ram2-map.md"),
    (0x00f020, 0x00f024, "ram2-format-wrapper-literal", "ram2-map.md"),
    (0x00f2e0, 0x00f2e8, "ram2-format-input-wrapper-literals", "ram2-map.md"),
    (0x00f410, 0x00f414, "ram2-duplicate-string-literal", "ram2-map.md"),
    (0x011a54, 0x011ad8, "ram2-format-input-dispatch", "ram2-map.md"),
    (0x011bec, 0x011bfc, "ram2-format-input-literals", "ram2-map.md"),
    (0x012044, 0x01204c, "ram2-sqrt-wrapper-literals", "ram2-map.md"),
    (0x012328, 0x01237c, "ram2-cosine-kernel-constants", "ram2-map.md"),
    (0x0124d8, 0x01250c, "ram2-sine-kernel-constants", "ram2-map.md"),
    (0x01489c, 0x0148d0, "ram2-half-window-selector-literals", "ram2-utilities.md"),
    (0x015168, 0x015174, "ram2-audio-counter-address-literals", "ram2-utilities.md"),
    (0x015234, 0x01523c, "ram2-timebase-measurement-literals", "ram2-utilities.md"),
    (0x0152ac, 0x0152b8, "ram2-timebase-wait-literals", "ram2-utilities.md"),
    (0x0179e8, 0x0179fc, "a2dp-cp-task0-descriptor", "cp-resident-audio.md"),
    (0x019c64, 0x019c68, "upper-rfft-assert-string-literal", "upper-ram-audio.md"),
    (0x019d1c, 0x019d24, "upper-rfft256-table-pointers", "upper-ram-audio.md"),
    (0x019d54, 0x019d5c, "upper-rfft512-table-pointers", "upper-ram-audio.md"),
    (0x019d88, 0x019d90, "upper-rfft128-table-pointers", "upper-ram-audio.md"),
    (0x01a0b4, 0x01a0b8, "upper-rfft-radix-constant", "upper-ram-audio.md"),
    (0x01ace0, 0x01acec, "upper-rfft-init-targets", "upper-ram-audio.md"),
    (0x01b654, 0x01b658, "upper-fir-down-zero", "upper-ram-audio.md"),
    (0x01ba98, 0x01ba9c, "upper-fir-direct-zero", "upper-ram-audio.md"),
    (0x01be48, 0x01be4c, "upper-fir-up-zero", "upper-ram-audio.md"),
    (0x01c9e8, 0x01ca08, "upper-fast-exp-constants", "upper-ram-audio.md"),
    (0x02557a, 0x025582, "elevoc-enn-storage-kind-tbh", "cp0-code.md"),
    (0x026806, 0x026810, "cp0-tail-literal-or-alignment-01", "cp0-tail.md"),
    (0x026a06, 0x026a18, "cp0-tail-literal-or-alignment-02", "cp0-tail.md"),
    (0x026a76, 0x026a80, "cp0-tail-literal-or-alignment-03", "cp0-tail.md"),
    (0x026ac6, 0x026ac8, "cp0-tail-literal-or-alignment-04", "cp0-tail.md"),
    (0x026bae, 0x026bb8, "cp0-tail-literal-or-alignment-05", "cp0-tail.md"),
    (0x026bca, 0x026bd4, "cp0-tail-literal-or-alignment-06", "cp0-tail.md"),
    (0x026bea, 0x026bf0, "cp0-tail-literal-or-alignment-07", "cp0-tail.md"),
    (0x026c06, 0x026c0c, "cp0-tail-literal-or-alignment-08", "cp0-tail.md"),
    (0x026d66, 0x026d68, "cp0-tail-literal-or-alignment-09", "cp0-tail.md"),
    (0x02710c, 0x027110, "cp0-tail-literal-or-alignment-10", "cp0-tail.md"),
    (0x0274b4, 0x0274bc, "cp0-tail-literal-or-alignment-11", "cp0-tail.md"),
    (0x027b0c, 0x027b14, "cp0-tail-literal-or-alignment-12", "cp0-tail.md"),
    (0x027e86, 0x027e8c, "cp0-tail-literal-or-alignment-13", "cp0-tail.md"),
    (0x02817e, 0x028188, "cp0-tail-literal-or-alignment-14", "cp0-tail.md"),
    (0x0284cc, 0x0284d4, "cp0-tail-literal-or-alignment-15", "cp0-tail.md"),
    (0x02862a, 0x028634, "cp0-tail-literal-or-alignment-16", "cp0-tail.md"),
    (0x028744, 0x028748, "cp0-tail-literal-or-alignment-17", "cp0-tail.md"),
    (0x028c7c, 0x028c84, "cp0-tail-literal-or-alignment-18", "cp0-tail.md"),
    (0x028dc4, 0x028dd0, "cp0-tail-literal-or-alignment-19", "cp0-tail.md"),
    (0x028ee8, 0x028eec, "cp0-tail-literal-or-alignment-20", "cp0-tail.md"),
    (0x0296a2, 0x0296a8, "cp0-tail-literal-or-alignment-21", "cp0-tail.md"),
    (0x029886, 0x0298a0, "cp0-tail-literal-or-alignment-22", "cp0-tail.md"),
    (0x029dc2, 0x029ddc, "cp0-tail-literal-or-alignment-23", "cp0-tail.md"),
    (0x02a0be, 0x02a0c4, "cp0-tail-literal-or-alignment-24", "cp0-tail.md"),
    (0x02a448, 0x02a45c, "cp0-tail-literal-or-alignment-25", "cp0-tail.md"),
    (0x02a5c2, 0x02a5c4, "cp0-tail-literal-or-alignment-26", "cp0-tail.md"),
    (0x02aab4, 0x02aac8, "cp0-tail-literal-or-alignment-27", "cp0-tail.md"),
    (0x02af66, 0x02af6c, "cp0-tail-literal-or-alignment-28", "cp0-tail.md"),
    (0x02b1c4, 0x02b1d8, "cp0-tail-literal-or-alignment-29", "cp0-tail.md"),
    (0x02c090, 0x02c094, "cp-text-2-zero-placeholder", "firmware-map.md#main-image"),
    (0x02c094, 0x02c098, "cp-text-3-zero-placeholder", "firmware-map.md#main-image"),
    (0x02d138, 0x02d13c, "cp-text-5-zero-placeholder", "firmware-map.md#main-image"),
    (0x039884, 0x039888, "cp-text-7-zero-placeholder", "firmware-map.md#main-image"),
    (0x042168, 0x04216c, "cp-text-9-zero-placeholder", "firmware-map.md#main-image"),
    (0x04216c, 0x042170, "cp-text-10-zero-placeholder", "firmware-map.md#main-image"),
    (0x042170, 0x042174, "cp-text-11-zero-placeholder", "firmware-map.md#main-image"),
    (0x042174, 0x042180, "overlay-alignment", "firmware-map.md#main-image"),
    (0x042184, 0x042230, "elevoc-provider-strings", "cp-model-map.md"),
    (0x042230, 0x04fd30, "elevoc-model-payload", "cp-model-map.md"),
    (0x04fd30, 0x04fd60, "elevoc-model-display-label", "cp-model-map.md"),
    (0x04fd60, 0x04fd70, "elevoc-model-lookup-record", "cp-model-map.md"),
    (0x04fd70, 0x04ff4c, "elevoc-operators-diagnostics", "cp-model-map.md"),
    (0x04ff4c, 0x04ff58, "elevoc-bf-callbacks", "cp-model-map.md"),
    (0x04ff58, 0x050130, "elevoc-module-diagnostics", "cp-model-map.md"),
    (0x050130, 0x050270, "elevoc-postfilter-bin-runs", "cp-model-map.md"),
    (0x050270, 0x050290, "elevoc-module-names", "cp-model-map.md"),
    (0x050290, 0x05029c, "elevoc-ns-callbacks", "cp-model-map.md"),
    (0x05029c, 0x0503ec, "elevoc-cp-diagnostics", "cp-model-map.md"),
    (0x0503ec, 0x0503f4, "elevoc-cp-profile-count-and-max", "cp-model-map.md"),
    (0x0503f8, 0x050400, "elevoc-cp-profile-sum", "cp-model-map.md"),
    (0x050400, 0x050414, "elevoc-cp-job1-record", "cp-model-map.md"),
    (0x050414, 0x050418, "elevoc-cp-profile-min", "cp-model-map.md"),
    (0x050418, 0x050464, "elevoc-cp-handler-names", "cp-model-map.md"),
    (0x050480, 0x0504f8, "elevoc-60-halfword-coefficients", "cp-model-map.md"),
    (0x050544, 0x050634, "elevoc-long-coefficients-a", "cp-model-map.md"),
    (0x05065c, 0x05066c, "elevoc-short-coefficients-a", "cp-model-map.md"),
    (0x05066c, 0x05075c, "elevoc-long-coefficients-b", "cp-model-map.md"),
    (0x050784, 0x050794, "elevoc-short-coefficients-b", "cp-model-map.md"),
    (0x0507f8, 0x0508e8, "elevoc-120-halfword-coefficients", "cp-model-map.md"),
    (0x0508e8, 0x0509e8, "elevoc-128-index-halfwords", "cp-model-map.md"),
    (0x0509e8, 0x0509f8, "elevoc-two-four-term-tables", "cp-model-map.md"),
    (0x050c00, 0x050c06, "cp-sbc-descriptor-format", "cp-audio.md"),
    (0x050c28, 0x050c60, "sbc-operations", "codec-operations.md"),
    (0x050c60, 0x050c70, "cp-sbc-descriptor-zero-tail", "cp-audio.md"),
    (0x050c70, 0x050c74, "cp-data-2-zero-placeholder", "firmware-map.md#main-image"),
    (0x050c74, 0x050c78, "cp-data-3-zero-placeholder", "firmware-map.md#main-image"),
    (0x050eb0, 0x050eb6, "cp-aac-descriptor-format", "cp-audio.md"),
    (0x050ed8, 0x050f10, "aac-operations", "codec-operations.md"),
    (0x050f10, 0x050f20, "cp-aac-descriptor-zero-tail", "cp-audio.md"),
    (0x050f20, 0x050f24, "cp-data-5-zero-placeholder", "firmware-map.md#main-image"),
    (0x051198, 0x052298, "llac-lookup-step-rows", "codec-data-map.md"),
    (0x0522a8, 0x0522f6, "llac-diagnostic-01", "codec-data-map.md"),
    (0x0522f8, 0x052305, "llac-diagnostic-02", "codec-data-map.md"),
    (0x05232c, 0x05237c, "llac-diagnostic-03", "codec-data-map.md"),
    (0x05237c, 0x052510, "llac-exp2-fraction", "codec-data-map.md"),
    (0x052510, 0x052578, "llac-exp2-integer", "codec-data-map.md"),
    (0x052578, 0x052586, "llac-diagnostic-04", "codec-data-map.md"),
    (0x052810, 0x056810, "llac-lookup-phases", "codec-data-map.md"),
    (0x056810, 0x057a10, "llac-threshold-rows", "codec-data-map.md"),
    (0x058894, 0x0588ac, "llac-mdct-window-selector-row", "cp6-coefficients.md"),
    (0x0588c4, 0x058f54, "llac-mdct-window-240-addressed", "cp6-coefficients.md"),
    (0x059044, 0x059648, "llac-mdct-window-220-addressed", "cp6-coefficients.md"),
    (0x059724, 0x05973c, "llac-rate-values", "codec-data-map.md"),
    (0x05981c, 0x0598ac, "llac-rate-init-tables", "codec-data-map.md"),
    (0x0598bc, 0x059906, "llac-diagnostic-05", "codec-data-map.md"),
    (0x059990, 0x0599a3, "llac-diagnostic-06", "codec-data-map.md"),
    (0x059a10, 0x059a27, "llac-diagnostic-07", "codec-data-map.md"),
    (0x059bc4, 0x059bd9, "llac-diagnostic-08", "codec-data-map.md"),
    (0x059c04, 0x059c0a, "cp-lhdc-descriptor-format", "cp-audio.md"),
    (0x059c2c, 0x059c64, "lhdc-operations", "codec-operations.md"),
    (0x059c64, 0x059c74, "cp-lhdc-descriptor-zero-tail", "cp-audio.md"),
    (0x059c74, 0x059c91, "llac-diagnostic-09", "codec-data-map.md"),
    (0x05a4c8, 0x05a4cc, "cp-data-7-zero-placeholder", "firmware-map.md#main-image"),
    (0x05a4d0, 0x05a4e9, "cp8-cp-decode-name", "cp8-data-map.md"),
    (0x05a5c4, 0x05a5db, "cp8-a2dp-init-name", "cp8-data-map.md"),
    (0x05a600, 0x05a623, "cp8-discard-name", "cp8-data-map.md"),
    (0x05a636, 0x05a638, "cp8-a2dp-queue-check-default", "cp8-data-map.md"),
    (0x05a64c, 0x05a652, "cp-lhdc5-descriptor-format", "cp-audio.md"),
    (0x05a674, 0x05a6ac, "lhdc5-operations", "codec-operations.md"),
    (0x05a6ac, 0x05a6bc, "cp-lhdc5-descriptor-zero-tail", "cp-audio.md"),
    (0x05a6bc, 0x05a6c0, "cp8-channel-selector-map", "cp8-data-map.md"),
    (0x05a6c0, 0x05a6d8, "cp8-transform-permutation120", "cp8-data-map.md"),
    (0x05a6d8, 0x05a708, "cp8-transform-permutation240", "cp8-data-map.md"),
    (0x05a708, 0x05a768, "cp8-transform-permutation480", "cp8-data-map.md"),
    (0x05a768, 0x05a868, "cp8-adaptive-step64", "cp8-data-map.md"),
    (0x05a868, 0x05a968, "cp8-byte-integer-log2", "cp8-data-map.md"),
    (0x05a968, 0x05a978, "cp8-decoder-internal-order", "cp8-data-map.md"),
    (0x05a978, 0x05a988, "cp8-workspace-record-order", "cp8-data-map.md"),
    (0x05a9ac, 0x05a9c9, "cp8-lhdc5-build", "cp8-data-map.md"),
    (0x05ab9c, 0x05abec, "cp8-init-format-log", "cp8-data-map.md"),
    (0x05abec, 0x05ac1c, "cp8-init-length-log", "cp8-data-map.md"),
    (0x05ae90, 0x05aebb, "cp8-channel-change-log", "cp8-data-map.md"),
    (0x05aee8, 0x05af04, "cp8-get-memory-name", "cp8-data-map.md"),
    (0x05af04, 0x05af24, "cp8-channel-select-name", "cp8-data-map.md"),
    (0x05af48, 0x05af68, "cp8-get-samples-name", "cp8-data-map.md"),
    (0x05af68, 0x05af80, "cp8-utility-process-name", "cp8-data-map.md"),
    (0x05af80, 0x05af99, "cp8-utility-init-name", "cp8-data-map.md"),
    (0x05afc4, 0x05b00c, "cp8-layout-pointer-triplets", "cp8-data-map.md"),
    (0x05b00c, 0x05b024, "cp8-init-small-record-pair", "cp8-data-map.md"),
    (0x05b024, 0x05b0e4, "cp8-layout-32byte-records", "cp8-data-map.md"),
    (0x05b0e4, 0x05b414, "cp8-layout-136byte-records-a", "cp8-data-map.md"),
    (0x05b414, 0x05b744, "cp8-layout-136byte-records-b", "cp8-data-map.md"),
    (0x05b744, 0x05b9c4, "cp8-decoder-scaling160", "cp8-data-map.md"),
    (0x05b9c8, 0x05ba58, "cp8-normalized-size-thresholds", "cp8-data-map.md"),
    (0x05bc60, 0x05bc64, "cp-data-9-zero-placeholder", "firmware-map.md#main-image"),
    (0x05bc64, 0x05bc68, "cp-data-10-zero-placeholder", "firmware-map.md#main-image"),
    (0x05bc68, 0x05bc6c, "cp-data-11-zero-placeholder", "firmware-map.md#main-image"),
    (0x060170, 0x060178, "prompt-standalone-bank-literals", "xip-label-dispatch.md"),
    (0x0cd98c, 0x0cd990, "xip-ntc-report-format-literal", "xip-peripheral-dispatch.md"),
    (0x0cda48, 0x0cda50, "xip-common-charge-literals", "xip-peripheral-dispatch.md"),
    (0x0cdb10, 0x0cdb18, "xip-default-charge-literals", "xip-peripheral-dispatch.md"),
    (0x0ce654, 0x0ce65c, "xip-slide-report-literals", "xip-peripheral-dispatch.md"),
    (0x0ced74, 0x0ced77, "xip-hf-mic-tbb-3", "xip-peripheral-dispatch.md"),
    (0x0ced88, 0x0ced8c, "xip-hf-mic-tbb-4", "xip-peripheral-dispatch.md"),
    (0x0cef04, 0x0cef0c, "xip-hf-mic-literals", "xip-peripheral-dispatch.md"),
    (0x0cf05e, 0x0cf066, "xip-key-state-tbb-8", "xip-peripheral-dispatch.md"),
    (0x0cf1de, 0x0cf1e2, "xip-box-state-tbb-4", "xip-peripheral-dispatch.md"),
    (0x0d2c00, 0x0d2c14, "xip-mic-mode-literals", "xip-peripheral-dispatch.md"),
    (0x0d2c7c, 0x0d2c7f, "xip-mic-tbb-3", "xip-peripheral-dispatch.md"),
    (0x0d2c90, 0x0d2c94, "xip-mic-tbb-4", "xip-peripheral-dispatch.md"),
    (0x0d2e28, 0x0d2e30, "xip-mic-report-literals", "xip-peripheral-dispatch.md"),
    (0x0d2e38, 0x0d2e3c, "xip-slide-store-literal", "xip-peripheral-dispatch.md"),
    (0x0d2e44, 0x0d2e48, "xip-adjacent-state-store-literal", "xip-peripheral-dispatch.md"),
    (0x0d2e50, 0x0d2e54, "xip-adjacent-state-read-literal", "xip-peripheral-dispatch.md"),
    (0x0dcee8, 0x0dcf30, "mcu-sensor-bridge-resource-literals", "xip-peripheral-data.md"),
    (0x0e7932, 0x0e793e, "prompt-audio-module-op-tbb", "xip-label-dispatch.md"),
    (0x0eef08, 0x0eef18, "elevoc-multi-eq-weight-literals", "xip-peripheral-literals.md"),
    (0x0eeffc, 0x0ef004, "elevoc-multi-eq-constructor-literals", "xip-peripheral-literals.md"),
    (0x0ef1ec, 0x0ef1f8, "elevoc-multi-eq-setter-literals", "xip-peripheral-literals.md"),
    (0x0ef224, 0x0ef228, "elevoc-scene-constructor-vtable-literal", "xip-peripheral-literals.md"),
    (0x0ef5b4, 0x0ef5d8, "elevoc-scene-arithmetic-and-trace-literals", "xip-peripheral-literals.md"),
    (0x0f02dc, 0x0f0300, "elevoc-plugin-input-constructor-literals", "xip-peripheral-literals.md"),
    (0x12033c, 0x120341, "ai-voice-mailbox-event-tbb", "voice-audio.md"),
    (0x145a78, 0x145ab8, "xip-l2cap-psm-diagnostic-pointers", "xip-tables.md"),
    (*MAIN_LITERAL_POOL, "main-diagnostic-literals", "byte-evidence.md#why-a-thumb-hit-was-removed"),
    (0x15ceec, 0x15cf08, "xip-hfp-indicator-diagnostic-pointers", "xip-tables.md"),
    (0x17800c, 0x178010, "xip-registration-literal", "xip-mixed.md"),
    (0x179918, 0x179940, "xip-service-event-literals", "xip-mixed.md"),
    (0x17ab28, 0x17ab38, "xip-sadd-diagnostic-literals", "xip-mixed.md"),
    (0x17ab38, 0x17ab44, "xip-sadd-deferred-pointers", "xip-mixed.md"),
    (0x17eaa6, 0x17eae4, "xip-event-tbh-31", "xip-mixed.md"),
    (0x181f5e, 0x182000, "xip-event-tbh-81", "xip-mixed.md"),
    (0x1837cc, 0x1837d3, "xip-service-tbb-7", "xip-mixed.md"),
    (0x183b0c, 0x183b3c, "xip-service-dispatch-log-literals", "xip-mixed.md"),
    (0x183c60, 0x183c7c, "xip-service-dispatch-tail-literals", "xip-mixed.md"),
    (0x192eaa, 0x192ec2, "prompt-request-type-tbh", "xip-label-dispatch.md"),
    (0x193654, 0x193712, "prompt-sound-id-tbh", "xip-label-dispatch.md"),
    (0x193984, 0x193a20, "prompt-resolver-first-literal-pool", "xip-label-dispatch.md"),
    (0x193b38, 0x193b9c, "prompt-resolver-tail-literal-pool", "xip-label-dispatch.md"),
    (0x1a1bc0, 0x1a1c49, "xip-eq-type-diagnostic-strings", "xip-tables.md"),
    (0x1a296c, 0x1a298c, "cp-vmul-single-element-diagnostic", "xip-label-middle.md"),
    (0x1a2994, 0x1a29a5, "capsensor-thread-name", "xip-label-middle.md"),
    (0x1a3fac, 0x1a400c, "voice-thread-and-timeout-names", "xip-label-middle.md"),
    (0x1a4038, 0x1a40c1, "xip-ai-spec-diagnostic-strings", "xip-tables.md"),
    (0x1a4160, 0x1a43f8, "xip-prompt-diagnostic-strings", "xip-tables.md"),
    (0x1a4c38, 0x1a4d11, "xip-l2cap-state-diagnostic-strings", "xip-tables.md"),
    (0x1a4d14, 0x1a4e92, "xip-avrcp-event-diagnostic-strings", "xip-tables.md"),
    (0x1a4eb4, 0x1a4f17, "xip-avdtp-event-diagnostic-strings", "xip-tables.md"),
    (0x1a4f80, 0x1a5518, "xip-hfp-event-diagnostic-strings", "xip-tables.md"),
    (0x1a58fc, 0x1a597f, "prompt-thread-and-timer-names", "xip-label-dispatch.md"),
    (0x1a6328, 0x1a6329, "xip-avrcp-empty-diagnostic", "xip-tables.md"),
    (0x1a632c, 0x1a6393, "xip-ecd-version-labels", "xip-label-neighbors.md"),
    (0x1a85f8, 0x1a8615, "xip-anc-sync-index-diagnostic", "xip-label-neighbors.md"),
    (0x1a86b0, 0x1a86cc, "xip-anc-null-result-diagnostic", "xip-label-neighbors.md"),
    (0x1a86d4, 0x1a86e6, "xip-anc-fir-leak-registration-name", "xip-label-neighbors.md"),
    (0x1a8710, 0x1a8723, "xip-anc-custom-leak-registration-name", "xip-label-neighbors.md"),
    (0x1a99e4, 0x1a9a2e, "xip-capsensor-sdm-range-diagnostic", "xip-label-neighbors.md"),
    (0x1a9a30, 0x1a9b0c, "xip-mcpp-startup-diagnostics", "xip-label-neighbors.md"),
    (0x1abc64, 0x1abc6e, "xip-prompt-fallback-diagnostic", "xip-tables.md"),
    (0x1ac420, 0x1ac522, "xip-l2cap-psm-diagnostic-strings", "xip-tables.md"),
    (0x1ac524, 0x1ac527, "xip-shared-bracket-diagnostic", "xip-tables.md"),
    (0x1ac730, 0x1ac770, "xip-hfp-indicator-diagnostic-strings", "xip-tables.md"),
    (0x1ad45c, 0x1ad48b, "prompt-dispatch-and-map-diagnostics", "xip-label-dispatch.md"),
    (0x1ad7e0, 0x1ad8aa, "battery-gauge-thresholds", "battery-reporting.md"),
    (0x1ad8ac, 0x1ada3c, "battery-rise-increment-records-a", "battery-reporting.md"),
    (0x1ada3c, 0x1adbcc, "battery-rise-increment-records-b", "battery-reporting.md"),
    (0x1adbcc, 0x1c0168, "sbc-audio-32k", "prompt-assets.md"),
    (0x1c0260, 0x1c0316, "ntc-thresholds", "peripherals.md"),
    (0x1c07ae, 0x1c07b0, "wear-setting-default-pair", "wear-behavior.md"),
    (0x1c09e8, 0x1c11e0, "hearing-ecd-hann-stored-words", "hearing-and-ear-scan.md"),
    (0x1c1220, 0x1c12e0, "hearing-test-tone-table", "hearing-and-ear-scan.md"),
    (0x1c1414, 0x1c14e4, "cp-load-bounds", "firmware-map.md#main-image"),
    (0x1c1610, 0x1c16d0, "xip-codec-capture-rate-rows", "xip-layout.md"),
    (0x1c16d0, 0x1c16e0, "xip-codec-capture-volume-steps", "xip-layout.md"),
    (0x1c16e0, 0x1c1800, "xip-codec-playback-rate-rows", "xip-layout.md"),
    (0x1c1b54, 0x1c1b5c, "xip-analog-input-gain-steps", "xip-layout.md"),
    (0x1c1b5c, 0x1c1b61, "xip-analog-input-gain-defaults", "xip-layout.md"),
    (0x1c8e58, 0x1c8ea0, "sensor-load-directory", "firmware-map.md#sensor-hub-directory"),
    (0x1cae44, 0x1cae48, "sensor-transfer-fir-zero-literal", "sensor0-runtime.md#the-transfer-estimators-repeatable-fir-stage"),
    (0x1d1822, 0x1d182e, "sensor-mcpp-command-tbb", "sensor0-code.md#bounded-thumb-dispatch-tables"),
    (0x1d2040, 0x1d2045, "sensor-capture-id-tbb", "sensor-callbacks.md#capture-dispatch"),
    (0x1d2060, 0x1d2078, "sensor-capture-dispatch-literals", "sensor0-runtime.md#audio-callbacks-resolved-by-user-id"),
    (0x1d20a8, 0x1d20bc, "sensor-playback-dispatch-literals", "sensor0-runtime.md#audio-callbacks-resolved-by-user-id"),
    (0x1d229c, 0x1d22bc, "sensor-stream-profiler-start-literals", "sensor0-runtime.md#stream-profiler-and-nominal-runtime-roots"),
    (0x1d24e4, 0x1d2508, "sensor-stream-profiler-post-literals", "sensor0-runtime.md#stream-profiler-and-nominal-runtime-roots"),
    (0x1d308c, 0x1d3095, "sensor-firlms-control-tbb", "sensor0-code.md#bounded-thumb-dispatch-tables"),
    (0x1d4276, 0x1d4288, "sensor-biquad-type-tbh", "sensor0-code.md#bounded-thumb-dispatch-tables"),
    (0x1d447c, 0x1d4480, "sensor-biquad-angle-literal", "sensor0-code.md#from-filter-coefficients-to-sinecosine"),
    (0x1d4874, 0x1d4894, "sensor-biquad-coefficient-literals", "sensor0-code.md#from-filter-coefficients-to-sinecosine"),
    (0x1d85f4, 0x1d8608, "sensor-cp-start-and-callback-literals", "sensor0-runtime.md#stream-profiler-and-nominal-runtime-roots"),
    (0x1d8924, 0x1d8928, "sensor-idle-tick-division-literal", "sensor0-runtime.md#stream-profiler-and-nominal-runtime-roots"),
    (0x1dc280, 0x1dc2b8, "sensor-trig-reducer-literals", "sensor0-code.md#from-filter-coefficients-to-sinecosine"),
    (0x1dcff0, 0x1dd010, "sensor-cosine-leaf-literals", "sensor0-code.md#from-filter-coefficients-to-sinecosine"),
    (0x1dd2ac, 0x1dd2bc, "sensor-radix256-reducer-literals", "sensor0-code.md#from-filter-coefficients-to-sinecosine"),
    (0x1dd680, 0x1dd68c, "sensor-pi-over-two-reducer-literals", "sensor0-code.md#from-filter-coefficients-to-sinecosine"),
    (0x1dd700, 0x1dd71c, "sensor-sine-leaf-literals", "sensor0-code.md#from-filter-coefficients-to-sinecosine"),
    (0x1e0d3c, 0x1e0edc, "sensor-cfft128-permutation", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e0edc, 0x1e124c, "sensor-cfft256-permutation", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e124c, 0x1e12bc, "sensor-cfft64-permutation", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e12bc, 0x1e12ec, "sensor-cfft-descriptors", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e12ec, 0x1e16ec, "sensor-cfft128-twiddles", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e16ec, 0x1e1eec, "sensor-cfft256-twiddles", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e1eec, 0x1e20ec, "sensor-cfft64-twiddles", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e20ec, 0x1e22ec, "sensor-rfft128-twiddles", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e22ec, 0x1e26ec, "sensor-rfft256-twiddles", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e26ec, 0x1e2eec, "sensor-rfft512-twiddles", "sensor-tables.md#fft-descriptors-permutation-and-coefficients"),
    (0x1e2f98, 0x1e3008, "sensor-c-heap-diagnostics", "sensor2-data.md#diagnostic-pools"),
    (0x1e3050, 0x1e3084, "sensor-sysfreq-report-formats", "sensor2-data.md#nominal-clock-arbitration"),
    (0x1e3718, 0x1e37ec, "sensor-channel-open-and-receive-diagnostics", "sensor2-data.md#diagnostic-pools"),
    (0x1e37ec, 0x1e3978, "sensor-trace-module-names", "sensor-tables.md#diagnostic-data-and-route-record"),
    (0x1e3978, 0x1e3a30, "sensor-trace-module-pointers", "sensor-tables.md#diagnostic-data-and-route-record"),
    (0x1e3a30, 0x1e3a70, "sensor-cpu-usage-report", "sensor2-data.md#nominal-clock-arbitration"),
    (0x1e4100, 0x1e4168, "sensor-bridge-object-names", "sensor2-data.md#bridge-rtos-objects"),
    (0x1e4168, 0x1e4178, "sensor-bridge-tx-mutex-attributes", "sensor2-data.md#bridge-rtos-objects"),
    (0x1e4178, 0x1e41b4, "sensor-bridge-composite-mailbox", "sensor2-data.md#bridge-rtos-objects"),
    (0x1e41b4, 0x1e41dc, "sensor-bridge-rx-thread-descriptor", "sensor2-data.md#bridge-rtos-objects"),
    (0x1e41dc, 0x1e4204, "sensor-bridge-tx-thread-descriptor", "sensor2-data.md#bridge-rtos-objects"),
    (0x1e4204, 0x1e4224, "sensor-bridge-semaphore-attributes", "sensor2-data.md#bridge-rtos-objects"),
    (0x1e4224, 0x1e4260, "sensor-qos-diagnostics", "sensor2-data.md#nominal-clock-arbitration"),
    (0x1e4260, 0x1e4280, "sensor-qos-weights-and-thresholds", "sensor2-data.md#nominal-clock-arbitration"),
    (0x1e4284, 0x1e429c, "sensor-qos-owner-ids", "sensor2-data.md#nominal-clock-arbitration"),
    (0x1e44e0, 0x1e44f0, "sensor-trace-client-descriptor", "sensor2-data.md#trace-and-timer-records"),
    (0x1e44f0, 0x1e44f8, "sensor-trace-client-prefix", "sensor2-data.md#trace-and-timer-records"),
    (0x1e4544, 0x1e4558, "sensor-bridge-ping-timer-descriptor", "sensor2-data.md#trace-and-timer-records"),
    (0x1e460c, 0x1e480c, "sensor-hardware-timer-diagnostics", "sensor2-data.md#diagnostic-pools"),
    (0x1e4bc0, 0x1e4e78, "sensor-capture-and-playback-diagnostics", "sensor2-data.md#diagnostic-pools"),
    (0x1e4e78, 0x1e51ec, "sensor-mcpp-diagnostic-names", "sensor-tables.md#diagnostic-data-and-route-record"),
    (0x1e51ec, 0x1e5214, "sensor-mcpp-thread-descriptor", "sensor0-code.md#two-roots-from-capture-service-startup"),
    (0x1e5214, 0x1e521a, "sensor-mcpp-route-prefix", "sensor-tables.md#diagnostic-data-and-route-record"),
    (0x1e521c, 0x1e53ac, "sensor-fir-lms-diagnostic-strings", "sensor-tables.md#diagnostic-data-and-route-record"),
    (0x1e53ac, 0x1e53c0, "sensor-capture-callbacks", "sensor-callbacks.md#capture-dispatch"),
    (0x1e54fc, 0x1e5510, "sensor-call-tx-operations", "sensor0-runtime.md#audio-callbacks-resolved-by-user-id"),
    (0x1e5510, 0x1e5524, "sensor-call-rx-operations", "sensor0-runtime.md#audio-callbacks-resolved-by-user-id"),
    (0x1e55bc, 0x1e55d0, "sensor-audio-rx-operations", "sensor0-runtime.md#audio-callbacks-resolved-by-user-id"),
    (0x1e600c, 0x1e6020, "sensor-cp-task8-descriptor", "sensor-callbacks.md"),
    (0x1e6020, 0x1e61a8, "sensor-mode-class-records", "sensor-callbacks.md"),
    (0x1e7054, 0x1e70d4, "sensor-pi-over-two-multiples", "sensor0-code.md#from-filter-coefficients-to-sinecosine"),
    (0x1e70d4, 0x1e73ec, "sensor-two-over-pi-base256", "sensor0-code.md#from-filter-coefficients-to-sinecosine"),
    (0x1e7444, 0x1e746c, "sensor-pi-over-two-split", "sensor0-code.md#from-filter-coefficients-to-sinecosine"),
    (0x1e7600, 0x1e7620, "sensor-wind-status-label-pointers", "sensor-wind-event.md"),
    (0x1e7f2c, 0x1e7f34, "sensor-fir-input-dispatch-tbb", "sensor-fir.md"),
    (0x1e90f6, 0x1e90fb, "sensor-transfer-estimator-selector-tbb", "sensor0-runtime.md#the-transfer-estimators-repeatable-fir-stage"),
    (0x1ebf54, 0x1ebf5c, "sensor-fir-stage-dispatch-tbb", "sensor-fir.md"),
    (0x1ee482, 0x1ee4a1, "sensor-secondary-frame-size-tbb", "sensor4-modes.md#secondary-anc-frame-geometry"),
    (0x1ee700, 0x1ee704, "sensor-secondary-decay-float", "sensor4-modes.md#secondary-anc-frame-geometry"),
    (0x1eeb2c, 0x1eeb30, "sensor-secondary-weight-float", "sensor4-modes.md#secondary-anc-frame-geometry"),
    (0x1f085a, 0x1f0861, "sensor-event-dispatch-tbb", "sensor-wind-event.md"),
    (0x1f1dac, 0x1f1dc4, "sensor-mixed-radix-setup-doubles", "sensor4-modes.md#factor-based-fft-worker"),
    (0x1f1ebe, 0x1f1ec6, "sensor-mixed-radix-butterfly-tbh", "sensor4-modes.md#factor-based-fft-worker"),
    (0x1f321c, 0x1f3226, "sensor-noise-state-tbh", "sensor4-modes.md#noise-scoring-and-state-retention"),
    (0x1f3228, 0x1f3280, "sensor-noise-score-floats", "sensor4-modes.md#noise-scoring-and-state-retention"),
    (0x1f36f4, 0x1f3704, "sensor-noise-score-tail-floats", "sensor4-modes.md#noise-scoring-and-state-retention"),
    (0x1f38fc, 0x1f3914, "sensor-noise-score-alternate-floats", "sensor4-modes.md#noise-scoring-and-state-retention"),
    (0x1f4e10, 0x1f4e17, "sensor-wind-dispatch-tbb", "sensor-dsp.md"),
    (0x1fb270, 0x1fb372, "sensor-wind-sine-model-window", "sensor-wind-event.md"),
    (0x1fbfc0, 0x1fc160, "main-rfft256-mixed-radix-swaps", "upper-ram-audio.md"),
    (0x1fc160, 0x1fc4d0, "main-rfft512-mixed-radix-swaps", "upper-ram-audio.md"),
    (0x1fc4d0, 0x1fc540, "main-rfft128-mixed-radix-swaps", "upper-ram-audio.md"),
    (0x1fc540, 0x1fc570, "main-rfft-complex-descriptors", "upper-ram-audio.md"),
    (0x1fc570, 0x1fc970, "main-rfft256-complex-cos-sin", "upper-ram-audio.md"),
    (0x1fc970, 0x1fd170, "main-rfft512-complex-cos-sin", "upper-ram-audio.md"),
    (0x1fd170, 0x1fd370, "main-rfft128-complex-cos-sin", "upper-ram-audio.md"),
    (0x1fd370, 0x1fd570, "main-rfft128-real-sin-cos", "upper-ram-audio.md"),
    (0x1fd570, 0x1fd970, "main-rfft256-real-sin-cos", "upper-ram-audio.md"),
    (0x1fd970, 0x1fe170, "main-rfft512-real-sin-cos", "upper-ram-audio.md"),
    (0x1fe208, 0x1fe210, "opus-version-string", "voice-audio.md"),
    (0x1fe230, 0x1fe364, "opus-fec-bandwidth-rate", "xip-post-sensor.md"),
    (0x1fe364, 0x1fe40c, "opus-celt-band-index-tables", "xip-post-sensor.md"),
    (0x1fe420, 0x1fe440, "opus-celt-tf-select", "xip-post-sensor.md"),
    (0x1fe468, 0x1fe492, "opus-celt-intensity-hysteresis", "xip-post-sensor.md"),
    (0x1fe494, 0x1fe4be, "opus-celt-intensity-thresholds", "xip-post-sensor.md"),
    (0x1fe4c0, 0x1fe540, "opus-celt-inverse-table", "xip-post-sensor.md"),
    (0x1fe540, 0x1fe57c, "opus-celt-pvq-row-pointers", "xip-post-sensor.md"),
    (0x1fe57c, 0x1ff95c, "opus-celt-pvq-counts", "xip-post-sensor.md"),
    (0x1ff97c, 0x1ffcf6, "opus-celt-cache-and-fft60", "xip-post-sensor.md"),
    (0x1ffcf8, 0x20046f, "opus-celt-fft120-240-480-and-band-alloc", "xip-post-sensor.md"),
    (0x200470, 0x201280, "opus-celt-mdct-twiddles", "xip-post-sensor.md"),
    (0x201280, 0x2012e4, "opus-celt-mode", "xip-post-sensor.md"),
    (0x2012e4, 0x2013d4, "opus-celt-four-fft-states", "xip-post-sensor.md"),
    (0x2013d4, 0x201b54, "opus-celt-fft-twiddles", "xip-post-sensor.md"),
    (0x201b54, 0x201b7e, "opus-celt-logn", "xip-post-sensor.md"),
    (0x201b80, 0x201c9c, "opus-celt-bands-and-window", "xip-post-sensor.md"),
    (0x201c9c, 0x201e2c, "opus-celt-pitch-and-energy-model", "xip-post-sensor.md"),
    (0x201e30, 0x201e59, "opus-celt-energy-coefficients", "xip-post-sensor.md"),
    (0x201e5c, 0x201e74, "opus-celt-fractional-log2", "xip-post-sensor.md"),
    (0x201e8c, 0x201e96, "opus-silk-ordering10", "xip-post-sensor.md"),
    (0x201e98, 0x201ea8, "opus-silk-ordering16", "xip-post-sensor.md"),
    (0x201eb4, 0x201f5f, "opus-silk-vad-and-target-rates-a", "xip-post-sensor.md"),
    (0x201f60, 0x201fcb, "opus-silk-target-rates-nb", "xip-post-sensor.md"),
    (0x201fcc, 0x20208b, "opus-silk-target-rates-wb", "xip-post-sensor.md"),
    (0x20208c, 0x2020b8, "opus-silk-lag-tables-stage2", "xip-post-sensor.md"),
    (0x2020c0, 0x202178, "opus-silk-lag-tables-stage3", "xip-post-sensor.md"),
    (0x202180, 0x20218f, "opus-silk-resampler-delay-dec", "xip-post-sensor.md"),
    (0x202190, 0x20219f, "opus-silk-resampler-delay-enc", "xip-post-sensor.md"),
    (0x2021a0, 0x2022a2, "opus-silk-resampler-coefficients", "xip-post-sensor.md"),
    (0x2022a4, 0x20244e, "opus-silk-fir-sigmoid-lsf", "xip-post-sensor.md"),
    (0x202450, 0x202610, "opus-silk-ltp-gain-tables", "xip-post-sensor.md"),
    (0x202648, 0x202a1a, "opus-silk-nlsf-nbmb-vectors", "xip-post-sensor.md"),
    (0x202a1c, 0x202ba2, "opus-silk-nlsf-nbmb-code-tables", "xip-post-sensor.md"),
    (0x202ba4, 0x202bcc, "opus-silk-nlsf-nbmb-descriptor", "xip-post-sensor.md"),
    (0x202bcc, 0x202dea, "opus-silk-nlsf-wb-vectors", "xip-post-sensor.md"),
    (0x202dec, 0x2033de, "opus-silk-nlsf-wb-code-tables", "xip-post-sensor.md"),
    (0x2033e0, 0x203408, "opus-silk-nlsf-wb-descriptor", "xip-post-sensor.md"),
    (0x203408, 0x203431, "opus-silk-delta-gain-icdf", "xip-post-sensor.md"),
    (0x203434, 0x20344c, "opus-silk-gain-icdf", "xip-post-sensor.md"),
    (0x203484, 0x2034e8, "opus-silk-transition-lp", "xip-post-sensor.md"),
    (0x2034f0, 0x203509, "opus-silk-stereo-pred-joint", "xip-post-sensor.md"),
    (0x20350c, 0x20352c, "opus-silk-stereo-quant", "xip-post-sensor.md"),
    (0x20354c, 0x203554, "opus-silk-uniform8-icdf", "xip-post-sensor.md"),
    (0x203558, 0x20356f, "opus-silk-pitch-contours-10ms-nb", "xip-post-sensor.md"),
    (0x203570, 0x203592, "opus-silk-pitch-contours", "xip-post-sensor.md"),
    (0x203594, 0x2035a9, "opus-silk-pitch-delta", "xip-post-sensor.md"),
    (0x2035ac, 0x2035cc, "opus-silk-pitch-lag", "xip-post-sensor.md"),
    (0x2035d0, 0x203672, "opus-silk-pulse-bits", "xip-post-sensor.md"),
    (0x203674, 0x20373a, "opus-silk-pulse-icdf-rate-levels", "xip-post-sensor.md"),
    (0x20373c, 0x20374e, "opus-silk-rate-level-icdf", "xip-post-sensor.md"),
    (0x203750, 0x2039c1, "opus-silk-shell-tables", "xip-post-sensor.md"),
    (0x2039c4, 0x2039ee, "opus-silk-sign-icdf", "xip-post-sensor.md"),
    (0x2056bc, 0x2056d5, "mcu-sensor-bridge-tx-mutex-name", "xip-peripheral-data.md"),
    (0x2056d8, 0x2056f3, "mcu-sensor-bridge-tx-mailbox-name", "xip-peripheral-data.md"),
    (0x2056f4, 0x205704, "mcu-sensor-bridge-tx-mutex-attributes", "xip-peripheral-data.md"),
    (0x205704, 0x205740, "mcu-sensor-bridge-tx-mailbox-descriptor", "xip-peripheral-data.md"),
    (0x205740, 0x205790, "mcu-sensor-bridge-rx-tx-thread-descriptors", "xip-peripheral-data.md"),
    (0x205790, 0x2057b0, "mcu-sensor-bridge-semaphore-attributes", "xip-peripheral-data.md"),
    (0x2064e4, 0x2064ec, "audio-mailbox-config-prefix", "runtime-dispatch.md#the-audio-mailbox"),
    (0x2065d4, 0x2065dc, "elevoc-ecns-plugin-descriptor", "cp0-code.md"),
    (0x206b58, 0x206b74, "xip-eq-type-diagnostic-pointers", "xip-tables.md"),
    (0x206b74, 0x206cb4, "elevoc-eight-hpf-coefficient-records", "xip-peripheral-literals.md"),
    (0x206cc0, 0x206ce0, "elevoc-multi-eq-scene-input-vtables", "xip-peripheral-literals.md"),
    (0x207300, 0x20730c, "elevoc-enn-conv1-record", "cp0-code.md"),
    (0x20737c, 0x207388, "elevoc-enn-gru-record", "cp0-code.md"),
    (0x207408, 0x207414, "elevoc-enn-reshape-record", "cp0-code.md"),
    (0x207438, 0x207444, "elevoc-enn-vmul-record", "cp0-code.md"),
    (0x208ce8, 0x208cf0, "voice-mailbox-config-prefix", "voice-audio.md"),
    (0x209170, 0x209190, "xip-ai-spec-diagnostic-pointers", "xip-tables.md"),
    (0x2092f8, 0x2093ac, "xip-prompt-diagnostic-pointers", "xip-tables.md"),
    (0x209c98, 0x209d10, "a2dp-delay-and-restream-timer-records", "stream-lifecycle.md#two-timers-per-device-record"),
    (0x209ebc, 0x209ec0, "a2dp-sbc-capabilities", "../README.md#audio-codecs"),
    (0x209ec0, 0x209ecb, "a2dp-lhdc5-capabilities", "../README.md#audio-codecs"),
    (0x209ecc, 0x209ed5, "a2dp-lhdc3-4-capabilities", "../README.md#audio-codecs"),
    (0x209ed8, 0x209ede, "a2dp-aac-capabilities", "../README.md#audio-codecs"),
    (0x20ac38, 0x20ac60, "xip-l2cap-state-diagnostic-pointers", "xip-tables.md"),
    (0x20ac64, 0x20ad08, "xip-avrcp-event-diagnostic-pointers", "xip-tables.md"),
    (0x20ae20, 0x20ae34, "xip-avdtp-event-diagnostic-pointers", "xip-tables.md"),
    (0x20b01c, 0x20b118, "xip-hfp-event-diagnostic-pointers", "xip-tables.md"),
    (0x20bd54, 0x20c564, "sbc-audio-16k-1", "prompt-assets.md"),
    (0x20c570, 0x21ed20, "sbc-audio-16k-2", "prompt-assets.md"),
    (0x21ed20, 0x21ef00, "prompt-asset-catalogue", "prompt-assets.md#two-proven-data-references"),
    (0x21ef00, 0x232a54, "sbc-audio-16k-3", "prompt-assets.md"),
    (0x232a64, 0x234954, "sbc-audio-16k-4", "prompt-assets.md"),
    (0x234954, 0x234974, "prompt-request-pool-descriptor", "xip-label-dispatch.md"),
    (0x234974, 0x23499c, "prompt-handler-thread-descriptor", "xip-label-dispatch.md"),
    (0x23499c, 0x2349d8, "prompt-three-timer-descriptors", "xip-label-dispatch.md"),
    (0x2352c4, 0x235438, "anc-iir-default-row-0-mask-1", "xip-audio-tail.md"),
    (0x235438, 0x23556c, "anc-iir-bounded-tail-0-0", "xip-audio-tail.md"),
    (0x23556c, 0x2356e0, "anc-iir-default-row-0-mask-2", "xip-audio-tail.md"),
    (0x2356e0, 0x235814, "anc-iir-bounded-tail-0-1", "xip-audio-tail.md"),
    (0x235814, 0x235988, "anc-iir-default-row-0-mask-4", "xip-audio-tail.md"),
    (0x235988, 0x235abc, "anc-iir-bounded-tail-0-2", "xip-audio-tail.md"),
    (0x235abc, 0x235c30, "anc-iir-default-row-0-mask-8", "xip-audio-tail.md"),
    (0x235c30, 0x235d64, "anc-iir-bounded-tail-0-3", "xip-audio-tail.md"),
    (0x235d64, 0x235ed8, "anc-iir-default-row-1-mask-1", "xip-audio-tail.md"),
    (0x235ed8, 0x23600c, "anc-iir-bounded-tail-1-0", "xip-audio-tail.md"),
    (0x23600c, 0x236180, "anc-iir-default-row-1-mask-2", "xip-audio-tail.md"),
    (0x236180, 0x2362b4, "anc-iir-bounded-tail-1-1", "xip-audio-tail.md"),
    (0x2362b4, 0x236428, "anc-iir-default-row-1-mask-4", "xip-audio-tail.md"),
    (0x236428, 0x23655c, "anc-iir-bounded-tail-1-2", "xip-audio-tail.md"),
    (0x23655c, 0x2366d0, "anc-iir-default-row-1-mask-8", "xip-audio-tail.md"),
    (0x2366d0, 0x236804, "anc-iir-bounded-tail-1-3", "xip-audio-tail.md"),
    (0x236804, 0x236978, "anc-iir-default-row-2-mask-1", "xip-audio-tail.md"),
    (0x236978, 0x236aac, "anc-iir-bounded-tail-2-0", "xip-audio-tail.md"),
    (0x236aac, 0x236c20, "anc-iir-default-row-2-mask-2", "xip-audio-tail.md"),
    (0x236c20, 0x236d54, "anc-iir-bounded-tail-2-1", "xip-audio-tail.md"),
    (0x236d54, 0x236ec8, "anc-iir-default-row-2-mask-4", "xip-audio-tail.md"),
    (0x236ec8, 0x236ffc, "anc-iir-bounded-tail-2-2", "xip-audio-tail.md"),
    (0x236ffc, 0x237170, "anc-iir-default-row-2-mask-8", "xip-audio-tail.md"),
    (0x237170, 0x2372a4, "anc-iir-bounded-tail-2-3", "xip-audio-tail.md"),
    (0x2372a4, 0x237418, "anc-iir-default-row-3-mask-1", "xip-audio-tail.md"),
    (0x237418, 0x23754c, "anc-iir-bounded-tail-3-0", "xip-audio-tail.md"),
    (0x23754c, 0x2376c0, "anc-iir-default-row-3-mask-2", "xip-audio-tail.md"),
    (0x2376c0, 0x2377f4, "anc-iir-bounded-tail-3-1", "xip-audio-tail.md"),
    (0x2377f4, 0x237968, "anc-iir-default-row-3-mask-4", "xip-audio-tail.md"),
    (0x237968, 0x237a9c, "anc-iir-bounded-tail-3-2", "xip-audio-tail.md"),
    (0x237a9c, 0x237c10, "anc-iir-default-row-3-mask-8", "xip-audio-tail.md"),
    (0x237c10, 0x237d44, "anc-iir-bounded-tail-3-3", "xip-audio-tail.md"),
    (0x237d44, 0x237eb8, "anc-iir-default-row-4-mask-1", "xip-audio-tail.md"),
    (0x237eb8, 0x237fec, "anc-iir-bounded-tail-4-0", "xip-audio-tail.md"),
    (0x237fec, 0x238160, "anc-iir-default-row-4-mask-2", "xip-audio-tail.md"),
    (0x238160, 0x238294, "anc-iir-bounded-tail-4-1", "xip-audio-tail.md"),
    (0x238294, 0x238408, "anc-iir-default-row-4-mask-4", "xip-audio-tail.md"),
    (0x238408, 0x23853c, "anc-iir-bounded-tail-4-2", "xip-audio-tail.md"),
    (0x23853c, 0x2386b0, "anc-iir-default-row-4-mask-8", "xip-audio-tail.md"),
    (0x2386b0, 0x2387e4, "anc-iir-bounded-tail-4-3", "xip-audio-tail.md"),
    (0x2387e4, 0x238958, "anc-iir-default-row-5-mask-1", "xip-audio-tail.md"),
    (0x238958, 0x238a8c, "anc-iir-bounded-tail-5-0", "xip-audio-tail.md"),
    (0x238a8c, 0x238c00, "anc-iir-default-row-5-mask-2", "xip-audio-tail.md"),
    (0x238c00, 0x238d34, "anc-iir-bounded-tail-5-1", "xip-audio-tail.md"),
    (0x238d34, 0x238ea8, "anc-iir-default-row-5-mask-4", "xip-audio-tail.md"),
    (0x238ea8, 0x238fdc, "anc-iir-bounded-tail-5-2", "xip-audio-tail.md"),
    (0x238fdc, 0x239150, "anc-iir-default-row-5-mask-8", "xip-audio-tail.md"),
    (0x239150, 0x239284, "anc-iir-bounded-tail-5-3", "xip-audio-tail.md"),
    (0x239284, 0x2393f8, "anc-iir-default-row-6-mask-1", "xip-audio-tail.md"),
    (0x2393f8, 0x23952c, "anc-iir-bounded-tail-6-0", "xip-audio-tail.md"),
    (0x23952c, 0x2396a0, "anc-iir-default-row-6-mask-2", "xip-audio-tail.md"),
    (0x2396a0, 0x2397d4, "anc-iir-bounded-tail-6-1", "xip-audio-tail.md"),
    (0x2397d4, 0x239948, "anc-iir-default-row-6-mask-4", "xip-audio-tail.md"),
    (0x239948, 0x239a7c, "anc-iir-bounded-tail-6-2", "xip-audio-tail.md"),
    (0x239a7c, 0x239bf0, "anc-iir-default-row-6-mask-8", "xip-audio-tail.md"),
    (0x239bf0, 0x239d24, "anc-iir-bounded-tail-6-3", "xip-audio-tail.md"),
    (0x239d24, 0x239e98, "anc-iir-default-row-7-mask-1", "xip-audio-tail.md"),
    (0x239e98, 0x239fcc, "anc-iir-bounded-tail-7-0", "xip-audio-tail.md"),
    (0x239fcc, 0x23a140, "anc-iir-default-row-7-mask-2", "xip-audio-tail.md"),
    (0x23a140, 0x23a274, "anc-iir-bounded-tail-7-1", "xip-audio-tail.md"),
    (0x23a274, 0x23a3e8, "anc-iir-default-row-7-mask-4", "xip-audio-tail.md"),
    (0x23a3e8, 0x23a51c, "anc-iir-bounded-tail-7-2", "xip-audio-tail.md"),
    (0x23a51c, 0x23a690, "anc-iir-default-row-7-mask-8", "xip-audio-tail.md"),
    (0x23a690, 0x23a7c4, "anc-iir-bounded-tail-7-3", "xip-audio-tail.md"),
    (0x23a7c4, 0x23a938, "anc-iir-default-row-8-mask-1", "xip-audio-tail.md"),
    (0x23a938, 0x23aa6c, "anc-iir-bounded-tail-8-0", "xip-audio-tail.md"),
    (0x23aa6c, 0x23abe0, "anc-iir-default-row-8-mask-2", "xip-audio-tail.md"),
    (0x23abe0, 0x23ad14, "anc-iir-bounded-tail-8-1", "xip-audio-tail.md"),
    (0x23ad14, 0x23ae88, "anc-iir-default-row-8-mask-4", "xip-audio-tail.md"),
    (0x23ae88, 0x23afbc, "anc-iir-bounded-tail-8-2", "xip-audio-tail.md"),
    (0x23afbc, 0x23b130, "anc-iir-default-row-8-mask-8", "xip-audio-tail.md"),
    (0x23b130, 0x23b264, "anc-iir-bounded-tail-8-3", "xip-audio-tail.md"),
    (0x23b270, 0x23b2d8, "playback-dynamic-eq-default", "xip-audio-tail.md"),
    (0x23b32c, 0x23c78c, "eq-default-parameter-records", "eq-installation.md#choosing-the-parameter-pair"),
    (0x23c78c, 0x23c7ac, "eq-default-parameter-pointers", "eq-installation.md#choosing-the-parameter-pair"),
    (0x23c7ac, 0x23dc0c, "eq-alternate-parameter-records", "eq-installation.md#choosing-the-parameter-pair"),
    (0x23dc0c, 0x23dc2c, "eq-alternate-parameter-pointers", "eq-installation.md#choosing-the-parameter-pair"),
    (0x23dc30, 0x23dc90, "spatial-preset", "spatial-audio.md#preset-coefficients-and-delay-state"),
    (0x23dc90, 0x23dca2, "a2dp-volume-table", "audio-gain.md"),
    (0x23dca4, 0x23dcb6, "alternate-volume-table", "audio-gain.md"),
    (0x23dcb8, 0x23dcca, "boot-volume-table", "audio-gain.md"),
    (0x23e13b, 0x23e13c, "quiet-pattern-initial-flag", "quiet-routing.md"),
    (0x23e154, 0x23e1d4, "gesture-context-init-a", "gesture-settings.md"),
    (0x23e1d4, 0x23e254, "gesture-context-init-b", "gesture-settings.md"),
    (0x23e2c3, 0x23e2c5, "hearing-session-initial-bytes", "init-data-map.md"),
    (0x23e2c8, 0x23e328, "hearing-six-band-initial-records", "init-data-map.md"),
    (0x23e328, 0x23e378, "hearing-compensation-initial-records", "init-data-map.md"),
    (0x23e378, 0x23e438, "ear-scan-result-initial-records", "init-data-map.md"),
    (0x23e438, 0x23e439, "hearing-message-counter-init", "init-peripherals.md"),
    (0x23e44c, 0x23e4ec, "hearing-10-record-eq-source-init", "init-peripherals.md"),
    (0x23e6d4, 0x23e738, "hearing-6-record-eq-source-a-init", "init-peripherals.md"),
    (0x23e960, 0x23e9c4, "hearing-6-record-eq-source-b-init", "init-peripherals.md"),
    (0x23ec2a, 0x23ec2b, "ear-scan-stage-gate-init", "init-peripherals.md"),
    (0x23ec2c, 0x23ec30, "hearing-cached-result-init", "init-data-map.md"),
    (0x23ec30, 0x23ec48, "hearing-tone-calibration-init", "init-data-map.md"),
    (0x23ec48, 0x23ec50, "hearing-tone-control-pair-init", "init-data-map.md"),
    (0x23ec50, 0x23ec52, "hearing-tone-envelope-denominator-init", "init-data-map.md"),
    (0x23ec54, 0x23ec60, "hearing-tone-generator-init", "init-data-map.md"),
    (0x23ec60, 0x23ed20, "hearing-compensation-lookup-init", "init-data-map.md"),
    (0x23ed2d, 0x23ed2e, "direct-clock-tune-gate-init", "init-data-map.md"),
    (0x23eec8, 0x23eecc, "eq-lane-mask-init", "init-data-map.md"),
    (0x23eef0, 0x23eff0, "spatial-fir-bank-a-index-0", "init-data-map.md"),
    (0x23f2f0, 0x23f3f0, "spatial-fir-bank-a-index-1", "init-data-map.md"),
    (0x23f6f0, 0x23f7f0, "spatial-fir-bank-a-index-2", "init-data-map.md"),
    (0x23faf0, 0x23fbf0, "spatial-fir-bank-b-index-0", "init-data-map.md"),
    (0x23fef0, 0x23fff0, "spatial-fir-bank-b-index-1", "init-data-map.md"),
    (0x2402f0, 0x2403f0, "spatial-fir-bank-b-index-2", "init-data-map.md"),
    (0x240818, 0x240820, "anc-module-registration-pair-init", "init-peripherals.md"),
    (0x240820, 0x241bf4, "anc-setter-copy-block-init", "init-peripherals.md"),
    (0x241c2c, 0x241c2e, "anc-capture-gate-bytes-init", "init-peripherals.md"),
    (0x241c50, 0x24223c, "anc-assist-config-block-init", "init-peripherals.md"),
    (0x242254, 0x24225c, "ear-leak-ratio-and-numerator-init", "init-peripherals.md"),
    (0x242314, 0x242318, "a2dp-cached-tune-ratio-init", "init-peripherals.md"),
    (0x242318, 0x24231c, "a2dp-state-word-sentinel-init", "init-peripherals.md"),
    (0x24231c, 0x242320, "a2dp-latency-factor-init", "init-data-map.md"),
    (0x24252c, 0x24253c, "elevoc-enn-op-registration-list", "cp0-code.md"),
    (0x24256c, 0x24257c, "elevoc-hpf-16khz-pointers-init", "xip-peripheral-literals.md"),
    (0x242580, 0x242590, "elevoc-hpf-8khz-pointers-init", "xip-peripheral-literals.md"),
    (0x242594, 0x242d88, "elevoc-postfilter-509-float-weights-init", "init-audio-state.md"),
    (0x242d88, 0x242da8, "elevoc-ecns-plugin-vtable", "cp0-code.md"),
    (0x242db0, 0x242df8, "enn-register-all-18-pointers-init", "init-audio-state.md"),
    (0x242df8, 0x243300, "enn-sigmoid-interpolation-table-init", "init-audio-state.md"),
    (0x243300, 0x243904, "enn-tanh-interpolation-table-init", "init-audio-state.md"),
    (0x243904, 0x243908, "enn-tanh-last-neighbor-word-init", "init-audio-state.md"),
    (0x243930, 0x243931, "wear-path-selector-init", "init-data-map.md"),
    (0x243934, 0x243938, "wear-history-index-init", "init-data-map.md"),
    (0x24394c, 0x243950, "wear-slot-order-init", "init-data-map.md"),
    (0x243950, 0x243958, "capsensor-two-float-init", "init-data-map.md"),
    (0x243960, 0x243967, "capsensor-seven-state-init", "init-data-map.md"),
    (0x2439cc, 0x2439d0, "playback-sync-skip-count-init", "init-data-map.md"),
    (0x243a7c, 0x243a80, "voice-pcm-default-read-count", "voice-audio.md"),
    (0x243c74, 0x243c94, "voice-opus-config-preset", "voice-audio.md"),
    (0x24423c, 0x244260, "anc-iir-44100-pointers", "xip-audio-tail.md"),
    (0x244260, 0x244284, "anc-iir-48000-pointers", "xip-audio-tail.md"),
    (0x244284, 0x2442a8, "anc-iir-50781-pointers", "xip-audio-tail.md"),
    (0x2444c8, 0x244630, "main-build-text-record", "coverage-report.md"),
]
# Boundaries and consumer are proved for these payloads, but their interior
# records are not classified. Do not count those bytes as documented data.
OPAQUE_ANNOTATIONS = {
    "elevoc-model-payload", "anc-setter-copy-block-init", "anc-assist-config-block-init",
} | {f"anc-iir-bounded-tail-{row}-{group}" for row in range(9) for group in range(4)}
UNPACKED_CLASSES = ("documented-data", "bounded-opaque", "thumb-candidate",
                    "conflict", "unclassified")

OTA_DIGEST = "9baddb14dbb6ac945d0191bf41d907a1610528c2357f7919884ed68898a6b61f"

FIELDS = ("start", "end_exclusive", "bytes", "region", "load_or_view_va",
          "evidence", "annotation", "source")


def index(d):
    regions = inventory(d)
    states = bytearray(len(d))
    # No summary double count: distinct physical offsets are labeled once, even
    # if multiple virtual walks reached them. Annotation and walk may conflict.
    for _, result in walk_contexts(d, regions):
        for offsets in result[4].values():
            for pos in offsets:
                states[pos] = 1

    names = set()
    prior = 0
    region_i = 0
    for start, end, name, source in ANNOTATIONS:
        if start < prior or not start < end <= len(d) or name in names or not source:
            raise ValueError(f"Bad annotation: {name}")
        while start >= regions[region_i][1]:
            region_i += 1
        if end > regions[region_i][1]:
            raise ValueError(f"Annotation crosses a region boundary: {name}")
        names.add(name)
        prior = end

    out = []
    annotation = 0
    for a, b, region, va in regions:
        p = a
        while p < b:
            while annotation < len(ANNOTATIONS) and ANNOTATIONS[annotation][1] <= p:
                annotation += 1
            if annotation < len(ANNOTATIONS):
                lo, hi, name, source = ANNOTATIONS[annotation]
            else:
                lo, hi, name, source = len(d), len(d), "", ""
            code = states[p]
            documented = lo <= p
            limit = min(b, hi if documented else lo)
            q = p + 1
            while q < limit and states[q] == code:
                q += 1
            if documented:
                kind = "bounded-opaque" if name in OPAQUE_ANNOTATIONS else "documented-data"
                evidence = "conflict" if code else kind
            else:
                evidence = "thumb-candidate" if code else "unclassified"
            out.append((p, q, q-p, region, None if va is None else va+p-a,
                        evidence, name if documented else "", source if documented else ""))
            p = q
    assert out[0][0] == 0 and out[-1][1] == len(d)
    assert all(prev[1] == this[0] for prev, this in zip(out, out[1:]))
    return out


def index_ota(d):
    """Cover wrapper bytes separately; LZMA is not a one-to-one offset map."""
    out = []
    end = 0x163050
    source = "../README.md#container-format"

    def add(a, b, region, evidence, name):
        if not a < b <= len(d) or (out[-1][1] if out else 0) != a:
            raise ValueError(f"Bad OTA range: {name}")
        out.append((a, b, b-a, region, None, evidence, name, source))

    if d[:4] != b"\xff" * 4 or d[end:] != b"CRC32_OF_IMAGE=0x4E9CC64B\nPRODUCT_ID=0x066C12\n":
        raise ValueError("Unexpected OTA framing")
    add(0, 4, "OTA preamble", "container-field", "preamble")
    p = 4
    for i in range(19):
        n = unpack_from(">I", d, p)[0]
        if n <= 13 or p + 4 + n > end:
            raise ValueError(f"Unexpected compressed size for stream {i}")
        region = f"LZMA stream {i}"
        add(p, p+4, region, "container-field", "compressed-length-be32")
        add(p+4, p+17, region, "container-field", "lzma-alone-header")
        add(p+17, p+4+n, region, "compressed-stream", "lzma-coded-body")
        p += 4+n
    if p != end:
        raise ValueError("Stream prefixes do not end at the trailer")
    newline = d.index(b"\n", end) + 1
    add(end, newline, "OTA trailer", "container-field", "image-crc-line")
    add(newline, len(d), "OTA trailer", "container-field", "product-id-line")
    return out


def print_rows(rows, query=()):
    print(*FIELDS, *(("query_offset", "byte_hex") if query else ()), sep="\t")
    for a, b, n, region, va, evidence, name, source in rows:
        print(f"0x{a:06x}", f"0x{b:06x}", n, region, "-" if va is None else f"0x{va:08x}",
              evidence, name or "-", source or "-", *query, sep="\t")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--ota", action="store_true", help="index the original compressed OTA instead")
    opts = parser.add_mutually_exclusive_group()
    opts.add_argument("--summary", action="store_true")
    opts.add_argument("--by-region", action="store_true",
                      help="show evidence byte counts per physical region")
    opts.add_argument("--unclassified", action="store_true",
                      help="output only currently unclassified unpacked ranges")
    opts.add_argument("--offset", type=lambda x: int(x, 0), help="return the range containing this file offset")
    args = parser.parse_args()
    d = args.image.read_bytes()
    if sha256(d).hexdigest() != (OTA_DIGEST if args.ota else DIGEST):
        parser.error("unrecognized image SHA-256 for the selected 1.1.0.90 mode")
    if args.offset is not None and not 0 <= args.offset < len(d):
        parser.error("offset is outside the selected image")
    if args.ota and args.unclassified:
        parser.error("--unclassified applies to the unpacked image only")
    rows = index_ota(d) if args.ota else index(d)
    keys = ("container-field", "compressed-stream") if args.ota else UNPACKED_CLASSES
    if args.summary:
        totals = Counter()
        for row in rows:
            totals[row[5]] += row[2]
        print("evidence\tbytes")
        for key in keys:
            print(key, totals[key], sep="\t")
        print("total", len(d), sep="\t")
    elif args.by_region:
        print("region", *keys, "total", sep="\t")
        totals_by_region = {}
        for row in rows:
            totals_by_region.setdefault(row[3], Counter())[row[5]] += row[2]
        for name, counts in totals_by_region.items():
            print(name, *(counts[k] for k in keys), sum(counts.values()), sep="\t")
    elif args.unclassified:
        print_rows(row for row in rows if row[5] == "unclassified")
    elif args.offset is not None:
        i = bisect_right([r[0] for r in rows], args.offset) - 1
        print_rows(rows[i:i+1], (f"0x{args.offset:06x}", f"0x{d[args.offset]:02x}"))
    else:
        print_rows(rows)


if __name__ == "__main__":
    main()
