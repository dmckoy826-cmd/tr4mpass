/*
 * test_recovery_detect.c -- Recovery-mode device detection & probe tests.
 */

#include "test_framework.h"
#include "integration_helpers.h"

#include "bypass/path_a.h"
#include "bypass/path_b.h"
#include "device/device.h"
#include "mocks/mock_control.h"

#include <stdio.h>
#include <string.h>

static void
test_recovery_detect_a15_cellular(void)
{
    device_info_t dev;
    const char *rec_serial =
        "SDOM:01 CPID:8110 CPRV:11 CPFM:03 SCEP:01 BDID:08 "
        "ECID:0011223344556677 IBFL:3C SRNM:[F2LREC12345] "
        "IMEI:[351234567890123]";

    printf("  [e2e] recovery detect A15 cellular + Path B probe\n");

    mock_reset_all();
    mock_irecv_set_device_info(0x1281, 0x0011223344556677ULL, rec_serial);
    mock_irecv_set_device_db_entry("iPhone14,5", "D17AP", "iPhone 13");

    ASSERT_EQ(device_detect_recovery(&dev), 0);
    ASSERT_EQ(dev.is_recovery_mode, 1);
    ASSERT_EQ(dev.is_dfu_mode, 0);
    ASSERT_EQ((int)dev.cpid, 0x8110);
    ASSERT_EQ(dev.ecid, 0x0011223344556677ULL);
    ASSERT_STREQ(dev.chip_id, "0x8110");
    ASSERT_STREQ(dev.chip_name, "A15");
    ASSERT_EQ(dev.checkm8_vulnerable, 0);
    ASSERT_STREQ(dev.serial, "F2LREC12345");
    ASSERT_STREQ(dev.imei, "351234567890123");
    ASSERT_EQ(dev.is_cellular, 1);
    ASSERT_STREQ(dev.product_type, "iPhone14,5");
    ASSERT_STREQ(dev.hardware_model, "D17AP");
    ASSERT_STREQ(dev.device_name, "iPhone 13");
    ASSERT_EQ(mock_call_log_contains("irecv_close"), 1);

    /* Path B accepts recovery-mode A12+; Path A rejects it. */
    ASSERT_EQ(path_b_module.probe(&dev), 1);
    ASSERT_EQ(path_a_module.probe(&dev), 0);
}

static void
test_recovery_detect_a10_requires_dfu_for_path_a(void)
{
    device_info_t dev;
    const char *rec_serial =
        "CPID:8010 CPRV:11 BDID:08 ECID:00AABBCCDDEEFF00 SRNM:[DMPTESTWIFI]";

    printf("  [e2e] recovery detect A10 checkm8 (rejected until DFU)\n");

    mock_reset_all();
    mock_irecv_set_device_info(0x1283, 0x00AABBCCDDEEFF00ULL, rec_serial);

    ASSERT_EQ(device_detect_recovery(&dev), 0);
    ASSERT_EQ(dev.is_recovery_mode, 1);
    ASSERT_EQ((int)dev.cpid, 0x8010);
    ASSERT_STREQ(dev.chip_name, "A10");
    ASSERT_EQ(dev.checkm8_vulnerable, 1);
    ASSERT_STREQ(dev.serial, "DMPTESTWIFI");
    ASSERT_EQ(dev.is_cellular, 0);

    /* checkm8 requires SecureROM DFU, not iBoot recovery. */
    ASSERT_EQ(path_a_module.probe(&dev), 0);
    ASSERT_EQ(path_b_module.probe(&dev), 0);
}

static void
test_recovery_detect_retry_and_rejections(void)
{
    device_info_t dev;
    const char *rec_serial = "CPID:8110 ECID:0011223344556677 SRNM:[RETRYOK]";

    printf("  [e2e] recovery detect usb retry + non-recovery rejections\n");

    /* First open fails, but 05ac:1281 is on libusb bus -> retry succeeds. */
    mock_reset_all();
    mock_libusb_set_device_list(1, 0x05AC, 0x1281);
    mock_irecv_set_device_info(0x1281, 0x0011223344556677ULL, rec_serial);
    mock_irecv_queue_open_error(-1);
    mock_irecv_queue_open_error(0);
    ASSERT_EQ(device_detect_recovery(&dev), 0);
    ASSERT_EQ(dev.is_recovery_mode, 1);
    ASSERT_STREQ(dev.serial, "RETRYOK");

    /* DFU mode (0x1227) must NOT be misclassified as recovery mode. */
    mock_reset_all();
    mock_irecv_set_device_info(0x1227, 0x0011223344556677ULL, rec_serial);
    ASSERT_EQ(device_detect_recovery(&dev), -1);
    ASSERT_EQ(dev.is_recovery_mode, 0);

    /* No device connected -> fails cleanly on first probe. */
    mock_reset_all();
    mock_irecv_set_open_error(-1);
    ASSERT_EQ(device_detect_recovery(&dev), -1);
}

void
run_recovery_detect_tests(void)
{
    test_recovery_detect_a15_cellular();
    test_recovery_detect_a10_requires_dfu_for_path_a();
    test_recovery_detect_retry_and_rejections();
}
