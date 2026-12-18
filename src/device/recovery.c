/*
 * recovery.c -- Apple Recovery Mode (0x1280..0x1283) device detection
 *               via libirecovery.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <libusb.h>
#include "compat/libirecovery_compat.h"

#include "device/device.h"
#include "device/usb_dfu.h"
#include "device/chip_db.h"
#include "util/log.h"

#define RECOVERY_PID_MIN 0x1280
#define RECOVERY_PID_MAX 0x1283

/* Check whether an Apple recovery-mode USB device (05ac:1280..1283) is
 * currently enumerated on the bus.  Used only after a single-shot
 * irecv_open_with_ecid() misses, so normal-mode detection avoids a
 * multi-second retry loop while WSL/usbipd recovery devices still get
 * open retries. */
static int usb_has_recovery_device(void)
{
    libusb_context  *ctx  = NULL;
    libusb_device  **devs = NULL;
    ssize_t          count;
    ssize_t          i;
    int              found = 0;

    if (libusb_init(&ctx) != LIBUSB_SUCCESS || !ctx)
        return 0;

    count = libusb_get_device_list(ctx, &devs);
    if (count > 0 && devs) {
        for (i = 0; i < count; i++) {
            struct libusb_device_descriptor desc;
            if (libusb_get_device_descriptor(devs[i], &desc) != LIBUSB_SUCCESS)
                continue;
            if (desc.idVendor == APPLE_VID &&
                desc.idProduct >= RECOVERY_PID_MIN &&
                desc.idProduct <= RECOVERY_PID_MAX) {
                found = 1;
                break;
            }
        }
    }
    if (devs)
        libusb_free_device_list(devs, 1);
    libusb_exit(ctx);
    return found;
}

/* Parse a hex token like "CPID:8110" or "ECID:0011223344556677". */
static int parse_serial_hex(const char *serial, const char *prefix,
                            uint64_t *out)
{
    const char *p;
    char       *endptr = NULL;

    if (!serial || !prefix || !out)
        return -1;
    p = strstr(serial, prefix);
    if (!p)
        return -1;
    p += strlen(prefix);
    *out = strtoull(p, &endptr, 16);
    if (!endptr || endptr == p) {
        *out = 0;
        return -1;
    }
    return 0;
}

/* Parse a bracketed token like "SRNM:[F2LXXXX]" or "IMEI:[35123...]". */
static int parse_serial_bracketed(const char *serial, const char *prefix,
                                  char *out, size_t out_len)
{
    const char *p;
    const char *end;
    size_t      n;

    if (!serial || !prefix || !out || out_len == 0)
        return -1;
    p = strstr(serial, prefix);
    if (!p)
        return -1;
    p += strlen(prefix);
    end = strchr(p, ']');
    if (!end || end <= p)
        return -1;
    n = (size_t)(end - p);
    if (n >= out_len)
        n = out_len - 1;
    memcpy(out, p, n);
    out[n] = '\0';
    return 0;
}

int device_detect_recovery(device_info_t *dev)
{
    irecv_client_t                  client    = NULL;
    irecv_error_t                   err;
    int                             mode      = 0;
    const struct irecv_device_info *info      = NULL;
    irecv_device_t                  irecv_dev = NULL;

    int                             saw_usb   = 0;

    if (!dev) {
        log_error("NULL device_info_t pointer");
        return -1;
    }

    memset(dev, 0, sizeof(*dev));

    /* Single-attempt probe first so normal-mode startup stays instant. */
    err = irecv_open_with_ecid(&client, 0);
    if (err != IRECV_E_SUCCESS || !client) {
        saw_usb = usb_has_recovery_device();
        if (saw_usb) {
            log_debug("Recovery USB device visible; retrying irecv_open...");
            err = irecv_open_with_ecid_and_attempts(&client, 0, 5);
        }
    }
    if (err != IRECV_E_SUCCESS || !client) {
        if (saw_usb)
            log_error("Recovery USB device (05ac:1280..1283) is connected, "
                      "but libirecovery could not open it: %s "
                      "(check USB permissions or run with sudo)",
                      irecv_strerror(err));
        else
            log_debug("No iRecovery device opened (%s)", irecv_strerror(err));
        return -1;
    }

    err = irecv_get_mode(client, &mode);
    if (err != IRECV_E_SUCCESS ||
        mode < IRECV_K_RECOVERY_MODE_1 || mode > IRECV_K_RECOVERY_MODE_4) {
        log_debug("iRecovery client is not in recovery mode (mode=0x%04X)",
                  (unsigned)mode);
        irecv_close(client);
        return -1;
    }

    dev->is_recovery_mode = 1;
    dev->is_dfu_mode      = 0;

    info = irecv_get_device_info(client);
    if (info) {
        uint64_t parsed = 0;

        /* Prefer explicit tags in serial_string when present so mocks and
         * partial descriptor parses stay consistent with info->cpid/ecid. */
        if (info->serial_string &&
            parse_serial_hex(info->serial_string, "CPID:", &parsed) == 0) {
            dev->cpid = (uint32_t)parsed;
        } else if (info->cpid != 0) {
            dev->cpid = (uint32_t)info->cpid;
        }

        if (info->serial_string &&
            parse_serial_hex(info->serial_string, "ECID:", &parsed) == 0) {
            dev->ecid = parsed;
        } else if (info->ecid != 0) {
            dev->ecid = (uint64_t)info->ecid;
        }

        if (info->srnm && info->srnm[0] != '\0') {
            snprintf(dev->serial, sizeof(dev->serial), "%s", info->srnm);
        } else if (!info->serial_string ||
                   parse_serial_bracketed(info->serial_string, "SRNM:[",
                                          dev->serial,
                                          sizeof(dev->serial)) != 0) {
            if (info->serial_string && info->serial_string[0] != '\0')
                snprintf(dev->serial, sizeof(dev->serial), "%s",
                         info->serial_string);
        }

        if (info->imei && info->imei[0] != '\0') {
            snprintf(dev->imei, sizeof(dev->imei), "%s", info->imei);
        } else if (info->serial_string) {
            (void)parse_serial_bracketed(info->serial_string, "IMEI:[",
                                         dev->imei, sizeof(dev->imei));
        }
    }

    if (dev->cpid != 0) {
        const chip_info_t *chip;
        snprintf(dev->chip_id, sizeof(dev->chip_id), "0x%04x", dev->cpid);
        chip = chip_db_lookup(dev->cpid);
        if (chip) {
            snprintf(dev->chip_name, sizeof(dev->chip_name), "%s", chip->name);
            dev->checkm8_vulnerable = chip->checkm8_vulnerable;
        } else {
            snprintf(dev->chip_name, sizeof(dev->chip_name), "Unknown");
            dev->checkm8_vulnerable = 0;
        }
    } else {
        log_warn("Recovery device opened (mode=0x%04X), but CPID could not "
                 "be read from USB descriptor", (unsigned)mode);
    }

    if (irecv_devices_get_device_by_client(client, &irecv_dev) ==
            IRECV_E_SUCCESS && irecv_dev) {
        if (irecv_dev->product_type)
            snprintf(dev->product_type, sizeof(dev->product_type), "%s",
                     irecv_dev->product_type);
        if (irecv_dev->hardware_model)
            snprintf(dev->hardware_model, sizeof(dev->hardware_model), "%s",
                     irecv_dev->hardware_model);
        if (irecv_dev->display_name)
            snprintf(dev->device_name, sizeof(dev->device_name), "%s",
                     irecv_dev->display_name);
    }

    dev->is_cellular = (dev->imei[0] != '\0' || dev->meid[0] != '\0');

    irecv_close(client);

    log_info("Device found in recovery mode (mode=0x%04X, CPID=0x%04X, ECID=0x%llX)",
             (unsigned)mode, dev->cpid, (unsigned long long)dev->ecid);
    return 0;
}
