/* rtl9210-rom-repair.c — write RTL9210B firmware to a bridge that is
 * stuck in its mask-ROM personality (USB VID_0BDA PID_9200, INQUIRY
 * product "RTL9200"), using the Realtek vendor command dialect over
 * SCSI pass-through on Windows.
 *
 * Why this exists: the vendor update tool cannot complete a write
 * from the ROM personality (see the README for the failure
 * analysis). Measurement on real hardware showed that, once the SPI
 * flash is electrically accessible again, the ROM personality
 * services the ordinary command dialect:
 *   - reads:  E2/0x92 (flash bulk read) across the whole map,
 *             E2/0xA5 (resident firmware header), E2/0xA2 (IC info),
 *             E2/0x96 (efuse read; the unit UUID lives at 0xFC)
 *   - writes: E3/0x10 (address latch) + E3/0x11 (data), accepted
 *             after an "unlock" read: ONE E2/0x92 read of EXACTLY
 *             0x60 bytes at 0xAC004000 before every latch. The exact
 *             length is the mechanism; a longer read at the same
 *             address does not substitute.
 *   E2/0xC2 (flash ID) is refused by the ROM personality in every
 *   form tried; this tool never asks for it.
 *
 * Safety design (the point of the tool):
 *   - DEFAULT MODE IS VERIFY-ONLY. No write-direction command is
 *     reachable unless an explicit write flag is given.
 *   - INTERLOCK before any write: INQUIRY vendor/product, resident
 *     firmware version (E2/0xA5), IC hardware id (E2/0xA2) and the
 *     efuse UUID (E2/0x96) must match the operator-supplied
 *     expectations; --uuid is mandatory for write modes. Units of
 *     this case family ship with identical USB descriptors and
 *     serials, so the efuse UUID is the only reliable identity.
 *   - WRITE-RANGE ASSERT: page writes are confined to the header/
 *     config window [0xAC004000,0xAC008000) and the main payload
 *     [0xAC020000,0xAC080000). The golden (factory recovery) region
 *     is never written, so the mask ROM + golden fallback survives
 *     any failure of this tool.
 *   - ORDER: payload first (reverse page order), then the config
 *     page, then the header/commit window LAST. Until the header is
 *     committed, the old header still describes the old payload, so
 *     a half-written unit stays in the recoverable ROM personality
 *     instead of half-booting.
 *   - Every written page is read back and byte-compared. Writes are
 *     paced (250 ms per page, 3 s pause every 16 pages): sustained
 *     unpaced writes made a real bridge drop off the bus.
 *   - --test1 writes exactly ONE page (the next unwritten payload
 *     page, derived live), single attempt, no retry, then verifies.
 *     Always run it before --finish.
 *
 * Identity/configuration values are NOT compiled in: the expected
 * UUID, expected resident firmware version, stock/patched config
 * page files and the target serial all come from the command line.
 * The firmware .bin is validated against the CRC-32 stored in its
 * own header (zlib CRC-32 over the payload segment), so no
 * per-release constants are needed either.
 *
 * Transport notes: synchronous IOCTL_SCSI_PASS_THROUGH on a handle
 * opened without FILE_FLAG_OVERLAPPED; a failed DeviceIoControl is
 * re-issued exactly once iff the error is 0x1F, or 0x45D with
 * direction OUT and length < 8 (mirrors the vendor executor);
 * every failure logs sub-path, Win32 error, SCSI status and sense
 * bytes to stderr. Per-command timeout is 10 s.
 *
 * Build (any of):
 *   zig cc -target x86_64-windows-gnu -O2 -o rtl9210-rom-repair.exe rtl9210-rom-repair.c
 *   (MSVC) cl /O2 rtl9210-rom-repair.c
 *
 * Usage:
 *   rtl9210-rom-repair <driveNumber> [options] [firmwareBin]
 *     (default)            verify-only: interlock + live page map
 *     --test1 <bin>        write ONE next-unwritten payload page
 *     --finish <bin> <pg>  full repair: payload -> config -> header
 *   Options:
 *     --uuid 0xXXXXXXXX    expected efuse UUID (required to write)
 *     --expect-fw A.B.C    expected resident firmware version
 *     --stock-page <file>  2048-byte stock config page (state check)
 *     --expect-serial <s>  serial the patched page must carry
 *
 * License: MIT. No vendor firmware or vendor tool code is included.
 */

#include <windows.h>
#include <winioctl.h>
#include <ntddscsi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stddef.h>

/* ------------------------------------------------------------------ */
/* SCSI pass-through transport (spt_exec) + work buffer: synchronous */
/* calls, the vendor's one-shot retry, symmetric buffer sizes and    */
/* full failure diagnostics (see header note).                        */
/* ------------------------------------------------------------------ */
/* ------------------------------------------------------------------ */

#define SPT_DATA_CAP 65536

typedef struct {
    SCSI_PASS_THROUGH spt;
    UCHAR sense[32];
    UCHAR data[SPT_DATA_CAP];
} SPTWB;

static SPTWB g_wb;

#define RTK_OK      0
#define RTK_IOERR   1
#define RTK_SENSE   2
#define RTK_TIMEOUT 3

/* --- failure diagnostics ------------------------------------------
 * On every spt_exec failure the sub-path, the Win32 error, the SCSI
 * status, the returned byte count, the post-call DataTransferLength
 * and the sense bytes are printed to stderr by spt_exec itself, so
 * no caller can silently discard them. Success paths print nothing.
 * Sub-path ids: */
enum {
    SPF_DIO = 1,    /* DeviceIoControl returned FALSE (gle is live) */
    SPF_SHORTRET,   /* IOCTL ok but returned fewer than header bytes */
    SPF_SENSE,      /* ScsiStatus != 0 (check condition) */
    SPF_SHORTXFER   /* data-in completed short of the requested length */
};

static void spt_fail_record(int path, DWORD gle, DWORD returned)
{
    fprintf(stderr, "  SPTFAIL path=%d gle=0x%08lX status=%02X returned=%lu dtl=%lu sense:",
            path, (unsigned long)gle, g_wb.spt.ScsiStatus,
            (unsigned long)returned, (unsigned long)g_wb.spt.DataTransferLength);
    for (int i = 0; i < 18; i++) fprintf(stderr, " %02X", g_wb.sense[i]);
    fprintf(stderr, "\n");
    fflush(stderr);
}

/* ------------------------------------------------------------------ */
/* CDB logging (flash.c addition)                                     */
/* ------------------------------------------------------------------ */

static void cdb_log(const UCHAR *cdb, UCHAR cdb_len, ULONG data_len, int dir_in)
{
    fprintf(stderr, "CDB:");
    for (int i = 0; i < cdb_len; i++) fprintf(stderr, " %02X", cdb[i]);
    fprintf(stderr, "  dir=%s len=%lu\n", dir_in ? "IN" : "OUT",
            (unsigned long)data_len);
    fflush(stderr);
}

/* ------------------------------------------------------------------ */
/* SHA-256 (self-contained, no external libs)                         */
/* ------------------------------------------------------------------ */

typedef struct { ULONG h[8]; unsigned long long total; UCHAR blk[64]; size_t blen; } SHA256;
static const ULONG SHAK[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha_block(SHA256 *s, const UCHAR *p)
{
    ULONG w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((ULONG)p[i*4] << 24) | ((ULONG)p[i*4+1] << 16) | ((ULONG)p[i*4+2] << 8) | p[i*4+3];
    for (int i = 16; i < 64; i++) {
        ULONG s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15] >> 3);
        ULONG s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    ULONG a=s->h[0],b=s->h[1],c=s->h[2],d=s->h[3],e=s->h[4],f=s->h[5],g=s->h[6],hh=s->h[7];
    for (int i = 0; i < 64; i++) {
        ULONG S1 = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25);
        ULONG ch = (e & f) ^ (~e & g);
        ULONG t1 = hh + S1 + ch + SHAK[i] + w[i];
        ULONG S0 = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22);
        ULONG mj = (a & b) ^ (a & c) ^ (b & c);
        ULONG t2 = S0 + mj;
        hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    s->h[0]+=a; s->h[1]+=b; s->h[2]+=c; s->h[3]+=d; s->h[4]+=e; s->h[5]+=f; s->h[6]+=g; s->h[7]+=hh;
}
static void sha_init(SHA256 *s)
{
    static const ULONG H0[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(s->h, H0, sizeof(H0)); s->total = 0; s->blen = 0;
}
static void sha_update(SHA256 *s, const UCHAR *p, size_t n)
{
    s->total += n;
    while (n) {
        size_t take = 64 - s->blen; if (take > n) take = n;
        memcpy(s->blk + s->blen, p, take); s->blen += take; p += take; n -= take;
        if (s->blen == 64) { sha_block(s, s->blk); s->blen = 0; }
    }
}
static void sha_final(SHA256 *s, UCHAR out[32])
{
    unsigned long long bits = s->total * 8;
    UCHAR pad = 0x80; sha_update(s, &pad, 1);
    UCHAR z = 0; while (s->blen != 56) sha_update(s, &z, 1);
    UCHAR lb[8]; for (int i = 0; i < 8; i++) lb[i] = (UCHAR)(bits >> (56 - 8*i));
    /* feed length without counting it in total: process manually */
    memcpy(s->blk + s->blen, lb, 8); sha_block(s, s->blk);
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (UCHAR)(s->h[i] >> 24); out[i*4+1] = (UCHAR)(s->h[i] >> 16);
        out[i*4+2] = (UCHAR)(s->h[i] >> 8);  out[i*4+3] = (UCHAR)(s->h[i]);
    }
}
static void sha256_hex(const UCHAR *data, size_t len, char out[65])
{
    SHA256 s; sha_init(&s); sha_update(&s, data, len);
    UCHAR d[32]; sha_final(&s, d);
    static const char *HX = "0123456789abcdef";
    for (int i = 0; i < 32; i++) { out[i*2] = HX[d[i] >> 4]; out[i*2+1] = HX[d[i] & 15]; }
    out[64] = 0;
}

/* ------------------------------------------------------------------ */
/* CRC32 (zlib / ISO-HDLC reflected, poly 0xEDB88320) — no libs       */
/* ------------------------------------------------------------------ */

static ULONG crc32_zlib(const UCHAR *data, size_t len)
{
    static ULONG tab[256]; static int built = 0;
    if (!built) {
        for (ULONG i = 0; i < 256; i++) {
            ULONG c = i;
            for (int k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320UL ^ (c >> 1)) : (c >> 1);
            tab[i] = c;
        }
        built = 1;
    }
    ULONG c = 0xFFFFFFFFUL;
    for (size_t i = 0; i < len; i++) c = tab[(c ^ data[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFUL;
}

/* Transport: synchronous DeviceIoControl, symmetric in/out buffer
 * sizes, and the vendor's one-shot retry — a failed request is
 * re-issued exactly once iff GLE == 0x1F (any command) or
 * GLE == 0x45D with direction = OUT and length < 8. The SPT struct
 * fields are: Length = sizeof, PathId 0, TargetId 1, Lun 0,
 * SenseInfoLength 32, offsets from offsetof. */
static int spt_exec(HANDLE h, const UCHAR *cdb, UCHAR cdb_len,
                    void *data, ULONG data_len, int dir_in,
                    ULONG timeout_ms, UCHAR *sense_out)
{
    DWORD returned = 0;
    BOOL ok;
    int retried = 0;

    memset(&g_wb, 0, sizeof(g_wb));
    g_wb.spt.Length = sizeof(SCSI_PASS_THROUGH);
    g_wb.spt.PathId = 0;
    g_wb.spt.TargetId = 1;
    g_wb.spt.Lun = 0;
    g_wb.spt.CdbLength = cdb_len;
    g_wb.spt.SenseInfoLength = (UCHAR)sizeof(g_wb.sense);
    g_wb.spt.DataIn = (UCHAR)(dir_in ? SCSI_IOCTL_DATA_IN : SCSI_IOCTL_DATA_OUT);
    g_wb.spt.DataTransferLength = data_len;
    g_wb.spt.TimeOutValue = (timeout_ms + 999) / 1000;
    if (g_wb.spt.TimeOutValue == 0) g_wb.spt.TimeOutValue = 1;
    g_wb.spt.SenseInfoOffset = (ULONG_PTR)offsetof(SPTWB, sense);
    g_wb.spt.DataBufferOffset = (ULONG_PTR)offsetof(SPTWB, data);
    memcpy(g_wb.spt.Cdb, cdb, cdb_len);
    cdb_log(cdb, cdb_len, data_len, dir_in);
    if (!dir_in && data && data_len) memcpy(g_wb.data, data, data_len);

    for (;;) {
        returned = 0;
        ok = DeviceIoControl(h, IOCTL_SCSI_PASS_THROUGH,
                             &g_wb, (DWORD)offsetof(SPTWB, data) + data_len,
                             &g_wb, (DWORD)offsetof(SPTWB, data) + data_len,
                             &returned, NULL);
        if (ok) break;
        DWORD gle = GetLastError();
        if (!retried && (gle == 0x1F ||
                         (gle == 0x45D && !dir_in && data_len < 8))) {
            retried = 1;
            fprintf(stderr, "  SPTRETRY gle=0x%08lX (vendor one-shot retry)\n",
                    (unsigned long)gle);
            fflush(stderr);
            /* Re-arm the output fields a failed call may have
             * overwritten; the CDB and the data payload are
             * re-issued byte-identically. */
            g_wb.spt.ScsiStatus = 0;
            g_wb.spt.DataTransferLength = data_len;
            if (!dir_in && data && data_len) memcpy(g_wb.data, data, data_len);
            continue;
        }
        spt_fail_record(SPF_DIO, gle, returned);
        return RTK_IOERR;
    }
    /* A successful data-OUT command returns only the SPT header
     * (56 B) from the Windows stack — there is no inbound data
     * area — so the header+data short-return test below, which
     * exists for reads, must not judge it. OUT success is exactly:
     * full header returned, ScsiStatus == 0, and the whole payload
     * transferred (DataTransferLength >= data_len). Anything else
     * falls through to the unchanged failure classification below.
     * (Measured on real hardware: an accepted E3/0x10 latch
     * returned status=00 dtl=4 returned=56 and was misclassified
     * as an I/O error by the read-oriented test order; genuine
     * rejections return status=02 dtl=0 and still fail below.) */
    if (!dir_in && returned >= (DWORD)sizeof(g_wb.spt) &&
        g_wb.spt.ScsiStatus == 0 &&
        g_wb.spt.DataTransferLength >= data_len) {
        if (sense_out) memcpy(sense_out, g_wb.sense, sizeof(g_wb.sense));
        return RTK_OK;
    }
    if (returned < (DWORD)offsetof(SPTWB, data)) {
        spt_fail_record(SPF_SHORTRET, 0, returned);
        return RTK_IOERR;
    }
    if (sense_out) memcpy(sense_out, g_wb.sense, sizeof(g_wb.sense));
    if (g_wb.spt.ScsiStatus != 0) {
        spt_fail_record(SPF_SENSE, 0, returned);
        return RTK_SENSE;
    }
    if (dir_in && data && data_len) {
        ULONG got = g_wb.spt.DataTransferLength;
        ULONG avail = returned - (DWORD)offsetof(SPTWB, data);
        if (got > avail) got = avail;
        if (got < data_len) {
            spt_fail_record(SPF_SHORTXFER, 0, returned);
            return RTK_IOERR;
        }
        memcpy(data, g_wb.data, data_len);
    }
    return RTK_OK;
}

/* ------------------------------------------------------------------ */
/* Vendor command layer */
/* ------------------------------------------------------------------ */

static UCHAR rtk_cdb(UCHAR *cdb, UCHAR rtk_cmd, ULONG addr, ULONG len)
{
    memset(cdb, 0, 16);
    cdb[0] = 0xE2;
    cdb[4] = rtk_cmd;
    cdb[8]  = (UCHAR)(addr & 0xFF);
    cdb[9]  = (UCHAR)((addr >> 8) & 0xFF);
    cdb[10] = (UCHAR)((addr >> 16) & 0xFF);
    cdb[11] = (UCHAR)((addr >> 24) & 0xFF);
    cdb[12] = (UCHAR)(len & 0xFF);
    cdb[13] = (UCHAR)((len >> 8) & 0xFF);
    cdb[14] = (UCHAR)((len >> 16) & 0xFF);
    cdb[15] = (UCHAR)((len >> 24) & 0xFF);
    return 16;
}

#define RTK_TIMEOUT_MS 10000

static int rtk_read(HANDLE h, UCHAR rtk_cmd, ULONG addr, void *out, ULONG len,
                    UCHAR *sense_out)
{
    UCHAR cdb[16];
    UCHAR cl = rtk_cdb(cdb, rtk_cmd, addr, len);
    return spt_exec(h, cdb, cl, out, len, 1, RTK_TIMEOUT_MS, sense_out);
}

static int rtk_inquiry(HANDLE h, UCHAR out36[36], UCHAR *sense_out)
{
    UCHAR cdb[12] = {0x12, 0, 0, 0, 0x24, 0, 0, 0, 0, 0, 0, 0};
    return spt_exec(h, cdb, 12, out36, 36, 1, RTK_TIMEOUT_MS, sense_out);
}


static void print_sense(const UCHAR *sense)
{
    fprintf(stderr, "  sense:");
    for (int i = 0; i < 18; i++) fprintf(stderr, " %02X", sense[i]);
    fprintf(stderr, "  (SK=%02X ASC=%02X ASCQ=%02X)\n",
            sense[2] & 0x0F, sense[12], sense[13]);
}

static const char *rc_name(int rc)
{
    switch (rc) {
    case RTK_OK: return "ok";
    case RTK_IOERR: return "io-error";
    case RTK_SENSE: return "check-condition";
    case RTK_TIMEOUT: return "timeout";
    }
    return "?";
}

static ULONG misc_base_from_inquiry(const UCHAR inq[36])
{
    char rev[5];
    memcpy(rev, inq + 32, 4);
    rev[4] = 0;
    if (strcmp(rev, "1.00") == 0 || strcmp(rev, "2.00") == 0)
        return 0xB3500000UL;
    return 0xB3700000UL;
}

static int boot_mode_of(HANDLE h, UCHAR *sense)
{
    UCHAR b = 0;
    int rc = rtk_read(h, 0xA6, 0, &b, 1, sense);
    if (rc != RTK_OK) return 1;
    if (b == 1) return 2;
    if (b == 2) return 3;
    return 1;
}

static const char *boot_mode_str(int mode)
{
    switch (mode) {
    case 1: return "Rom";
    case 2: return "Flash";
    case 3: return "Golden";
    default: return "Unknown";
    }
}

/* IC info: returns the raw hwid / internal-id dwords — the hwid IS
 * the IC version (0xA0010001 = A, 0xA0010002 = B). Returns 0 when hwid+intID were read (pkg may still be
 * unset on gate-fail); otherwise the transport rc of the failed read. */
static int ic_info(HANDLE h, ULONG base, ULONG *hwid_out, ULONG *intid_out,
                   int *pkg_type, UCHAR *sense)
{
    UCHAR raw[4] = {0, 0, 0, 0};
    int rc = rtk_read(h, 0xA2, base + 0xC8, raw, 4, sense);
    if (rc != RTK_OK) return rc;
    ULONG hwid = (ULONG)raw[0] | ((ULONG)raw[1] << 8) |
                 ((ULONG)raw[2] << 16) | ((ULONG)raw[3] << 24);
    *hwid_out = hwid;
    rc = rtk_read(h, 0xA2, base + 0xC4, raw, 4, sense);
    if (rc != RTK_OK) return rc;
    *intid_out = (ULONG)raw[0] | ((ULONG)raw[1] << 8) |
                 ((ULONG)raw[2] << 16) | ((ULONG)raw[3] << 24);
    if ((hwid >> 16) != 0xA001UL) return 0;     /* vendor gate */
    rc = rtk_read(h, 0xA2, base + 0x10, raw, 4, sense);
    if (rc != RTK_OK) return rc;
    ULONG v = (ULONG)raw[0] | ((ULONG)raw[1] << 8) | ((ULONG)raw[2] << 16) | ((ULONG)raw[3] << 24);
    if (base == 0xB3500000UL) *pkg_type = (int)((v >> 27) & 7);
    else                      *pkg_type = (int)((v >> 28) & 3);
    return 0;
}

static const char *pkg_type_str(int pkg, char *scratch)
{
    switch (pkg) {
    case 0: return "PCIE";
    default: snprintf(scratch, 16, "0x%02x", pkg); return scratch;
    }
}

static int read_uuid_dword(HANDLE h, int boot_mode, ULONG *val, UCHAR *sense)
{
    UCHAR raw[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    int rc;
    if (boot_mode == 1) rc = rtk_read(h, 0x96, 0xFC, raw, 4, sense);
    else                rc = rtk_read(h, 0xC3, 0, raw, 4, sense);
    if (rc != RTK_OK) return 0;
    *val = (ULONG)raw[0] | ((ULONG)raw[1] << 8) | ((ULONG)raw[2] << 16) | ((ULONG)raw[3] << 24);
    return *val != 0xFFFFFFFFUL;
}

#define CONF_ADDR 0xAC004000UL
#define CONF_READ_LEN 0x1000
#define CONF_OFF 0x800
#define CONF_LEN 0x800

static const char *const CFG_KEYS[] = {
    "U2PHY", "U3PHY", "VID", "PID", "MANUFACTURE", "PRODUCT", "SERIAL",
    "SCSI_PRODUCT", "SCSI_VENDOR", "USB_SELF_PWR", "DISK_HOTPLUG", "LED",
    "PINMUX1", "PINMUX2", "U2_MAXPWR", "U3_MAXPWR", "ASPMDIS",
    "PCIE_REFCLK", "DISK_IPS_THRES", "SWR_1_2V", "EN_UPS", "PD",
    "CUSTOMIZED_LED", "SUSPEND_LED_OFF", "FORCE_USB_SPEED",
    "FORCE_PCIE_SPEED", "EN_U1U2", "FORCE_USB_QUIRK", "FORCE_PCIE_QUIRK",
    "FAN", "DIS_SHOW_EMPTY_DISK", "FORCE_SATA_NORMAL_DMA", "UART_DBG_PIN",
    "FINGER_PRINT_EN", "RM_INTERNAL_RD", "HS_AUTO_SWITCH",
    "UART_BAUD_RATE", "CUSTOMIZED_DISK_IDENTIFY", "HW_LED_CFG",
    "CDROM_CFG", "SUPPORT_HID", "LATE_INIT_DISK", "SCSI_WP_PIN",
    "SD_MMC_TYPE", "FORCE_PORT_TYPE", "BCDDEVICE", "SUSPEND_DISK_OFF",
    "SCSI_WB_PIN", "CUSTOMIZED_FEATURE", "PERIPH_API", "RAID_CFG"
};
#define CFG_NKEYS (sizeof(CFG_KEYS) / sizeof(CFG_KEYS[0]))

static int read_conf_page(HANDLE h, UCHAR *out, UCHAR *sense)
{
    UCHAR *raw = (UCHAR *)malloc(CONF_READ_LEN);
    if (!raw) return RTK_IOERR;
    memset(raw, 0, CONF_READ_LEN);
    int rc = rtk_read(h, 0x92, CONF_ADDR, raw, CONF_READ_LEN, sense);
    if (rc == RTK_OK) memcpy(out, raw + CONF_OFF, CONF_LEN);
    free(raw);
    return rc;
}

static int disconn_force_usb2(HANDLE h, ULONG base, UCHAR *sense)
{
    UCHAR raw[4] = {0, 0, 0, 0};
    int rc = rtk_read(h, 0xA2, base + 0xF8, raw, 4, sense);
    if (rc != RTK_OK) return -1;
    return raw[0] & 1;
}

static HANDLE open_phys(DWORD num, char *path_out, size_t cap)
{
    snprintf(path_out, cap, "\\\\.\\PhysicalDrive%lu", (unsigned long)num);
    HANDLE fh = CreateFileA(path_out, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                            OPEN_EXISTING, 0, NULL);
    if (fh == INVALID_HANDLE_VALUE)
        fh = CreateFileA(path_out, GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                         OPEN_EXISTING, 0, NULL);
    return fh;
}

static void inq_field(const UCHAR *inq, int off, int len, char *out, size_t cap)
{
    size_t n = 0;
    for (int i = 0; i < len && n + 1 < cap; i++) {
        char c = (char)inq[off + i];
        out[n++] = (c >= 0x20 && c < 0x7F) ? c : '.';
    }
    out[n] = 0;
    while (n > 0 && out[n - 1] == ' ') out[--n] = 0;
}


/* ------------------------------------------------------------------ */
/* Expected identity profile — ALL values are runtime-supplied.      */
/* Nothing about a specific unit is compiled into this tool.         */
/* ------------------------------------------------------------------ */

#define EXP_VENDOR   "Realtek"
#define EXP_IC       0xA0010002UL   /* RTL9210B hardware id */
static ULONG EXP_UUID = 0;              /* --uuid (required for write modes) */
static int   EXP_FW_SET = 0;            /* --expect-fw given */
static ULONG EXP_FW_MAJ = 0, EXP_FW_MIN = 0, EXP_FW_PAT = 0;
static char  STOCK_PAGE_SHA256[65] = "";   /* sha256 of --stock-page file */
static char  PATCHED_PAGE_SHA256[65] = ""; /* sha256 of the patched page file */
static const char *EXPECT_SERIAL = NULL;   /* --expect-serial */

static UCHAR *read_file_all(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return NULL; }
    UCHAR *buf = (UCHAR *)malloc((size_t)n ? (size_t)n : 1);
    if (!buf) { fclose(f); return NULL; }
    if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return NULL; }
    fclose(f); *len_out = (size_t)n; return buf;
}

static int write_file_all(const char *path, const UCHAR *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    int ok = (len == 0 || fwrite(data, 1, len, f) == len);
    fclose(f); return ok ? 0 : -1;
}

/* Interlock: INQUIRY + resident firmware header (E2/0xA5) + IC
 * version (E2/0xA2) + efuse UUID (E2/0x96 @0xFC), all on the
 * already-open handle. Prints PASS/FAIL per field. Returns 1 iff
 * all checked fields pass. E2/0xA6 (boot mode) is never emitted:
 * in the ROM personality it answers at most once per power cycle. */
static int run_interlock(HANDLE h, UCHAR *sense)
{
    int all = 1;
    printf("INTERLOCK(ROM) profile: Vendor \"%s\" Product \"RTL9200\" IC 0x%08lX UUID 0x%08lX%s FW %s\n",
           EXP_VENDOR, (unsigned long)EXP_IC, (unsigned long)EXP_UUID,
           EXP_UUID ? "" : " (unchecked)", EXP_FW_SET ? "operator-supplied" : "(unchecked)");
    UCHAR inq[36]; memset(inq, 0, sizeof(inq));
    int rc = rtk_inquiry(h, inq, sense);
    if (rc != RTK_OK) {
        printf("INTERLOCK INQUIRY: FAIL (read error %s)\n", rc_name(rc));
        if (rc == RTK_SENSE) print_sense(sense);
        return 0;
    }
    char vendor[16], product[32], rev[8];
    inq_field(inq, 8, 8, vendor, sizeof(vendor));
    inq_field(inq, 16, 16, product, sizeof(product));
    inq_field(inq, 32, 4, rev, sizeof(rev));
    int ok = strcmp(vendor, EXP_VENDOR) == 0;
    printf("INTERLOCK Vendor : \"%s\" vs \"%s\" : %s\n", vendor, EXP_VENDOR, ok ? "PASS" : "FAIL");
    all &= ok;
    ok = strcmp(product, "RTL9200") == 0;
    printf("INTERLOCK Product: \"%s\" vs \"RTL9200\" (ROM personality) : %s\n", product, ok ? "PASS" : "FAIL");
    all &= ok;
    ULONG base = misc_base_from_inquiry(inq);

    UCHAR hdr[20]; memset(hdr, 0, sizeof(hdr));
    rc = rtk_read(h, 0xA5, 0, hdr, sizeof(hdr), sense);
    if (rc != RTK_OK) {
        printf("INTERLOCK FW version: FAIL (flash header read error %s)\n", rc_name(rc));
        if (rc == RTK_SENSE) print_sense(sense);
        return 0;
    }
    ULONG dw[5];
    for (int i = 0; i < 5; i++)
        dw[i] = (ULONG)hdr[i*4] | ((ULONG)hdr[i*4+1] << 8) | ((ULONG)hdr[i*4+2] << 16) | ((ULONG)hdr[i*4+3] << 24);
    if (EXP_FW_SET) {
        ok = (dw[0] == EXP_FW_MAJ && dw[1] == EXP_FW_MIN && dw[2] == EXP_FW_PAT);
        printf("INTERLOCK FW     : %lu.%lu.%lu vs %lu.%lu.%lu (resident, pre-commit) : %s\n",
               (unsigned long)dw[0], (unsigned long)dw[1], (unsigned long)dw[2],
               EXP_FW_MAJ, EXP_FW_MIN, EXP_FW_PAT, ok ? "PASS" : "FAIL");
        all &= ok;
    } else {
        printf("INTERLOCK FW     : %lu.%lu.%lu (resident, pre-commit; no --expect-fw given)\n",
               (unsigned long)dw[0], (unsigned long)dw[1], (unsigned long)dw[2]);
    }

    ULONG hwid = 0, intid = 0; int pkg = -1;
    int ic_rc = ic_info(h, base, &hwid, &intid, &pkg, sense);
    if (ic_rc != 0) {
        printf("INTERLOCK IC version: FAIL (read error %s)\n", rc_name(ic_rc));
        return 0;
    }
    ok = (hwid == EXP_IC);
    printf("INTERLOCK IC     : 0x%08lX vs 0x%08lX : %s\n", (unsigned long)hwid, (unsigned long)EXP_IC, ok ? "PASS" : "FAIL");
    all &= ok;

    /* UUID via the mode-1 efuse path: E2/0x96 @0xFC len 4. */
    UCHAR raw[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    rc = rtk_read(h, 0x96, 0xFC, raw, 4, sense);
    if (rc != RTK_OK) {
        printf("INTERLOCK UUID   : FAIL (E2/0x96 read error %s)\n", rc_name(rc));
        if (rc == RTK_SENSE) print_sense(sense);
        return 0;
    }
    ULONG uuid = (ULONG)raw[0] | ((ULONG)raw[1] << 8) | ((ULONG)raw[2] << 16) | ((ULONG)raw[3] << 24);
    if (EXP_UUID == 0) {
        printf("INTERLOCK UUID   : %08lX (E2/0x96; no --uuid given, informational only)\n", (unsigned long)uuid);
    } else {
        ok = (uuid == EXP_UUID);
        printf("INTERLOCK UUID   : %08lX vs %08lX (E2/0x96) : %s\n", (unsigned long)uuid, (unsigned long)EXP_UUID, ok ? "PASS" : "FAIL");
        all &= ok;
    }
    printf("INTERLOCK RESULT: %s\n", all ? "PASS" : "FAIL");
    fflush(stdout);
    return all;
}

/* Read the full config window (0x1000 @ 0xAC004000) via RTK 0x92 and
 * check the second-half page against the recorded backup hash. */
static int check_config_page(HANDLE h, UCHAR *sense, UCHAR *window_out /*0x1000 or NULL*/)
{
    UCHAR *win = (UCHAR *)malloc(0x1000);
    if (!win) return 0;
    int rc = rtk_read(h, 0x92, CONF_ADDR, win, 0x1000, sense);
    if (rc != RTK_OK) {
        printf("CONFIG PAGE: FAIL (read error %s)\n", rc_name(rc));
        if (rc == RTK_SENSE) print_sense(sense);
        free(win); return 0;
    }
    char hex[65]; sha256_hex(win + CONF_OFF, CONF_LEN, hex);
    if (!STOCK_PAGE_SHA256[0]) {
        printf("CONFIG PAGE sha256(page): %s (no --stock-page given; informational)\n", hex);
        fflush(stdout);
        if (window_out) memcpy(window_out, win, 0x1000);
        free(win); return 1;
    }
    int ok = strcmp(hex, STOCK_PAGE_SHA256) == 0;
    printf("CONFIG PAGE sha256(page): %s vs stock page %s : %s\n", hex, STOCK_PAGE_SHA256, ok ? "PASS" : "FAIL");
    fflush(stdout);
    if (window_out) memcpy(window_out, win, 0x1000);
    free(win); return ok;
}

/* Read an arbitrary flash range via RTK 0x92 in <=0x1000 chunks
 * (page-sized: a 0x8000 single transfer at 0xAC020000 returned
 * io-error on a real bridge). */
static int read_flash_range(HANDLE h, ULONG addr, UCHAR *out, ULONG len, UCHAR *sense)
{
    ULONG done = 0;
    while (done < len) {
        ULONG chunk = len - done; if (chunk > 0x1000) chunk = 0x1000;
        int rc = rtk_read(h, 0x92, addr + done, out + done, chunk, sense);
        if (rc != RTK_OK) return rc;
        done += chunk;
    }
    return RTK_OK;
}

/* Host-side bin validation: magic + zlib CRC32 over the payload
 * range, checked against the CRC stored in the bin's own header. */
static int validate_bin(const UCHAR *bin, size_t bin_len)
{
    static const UCHAR magic[4] = {0x36, 0x31, 0x46, 0x97};
    if (bin_len < 0x4000 + 0x60000) { printf("BIN: FAIL (file too small: %zu bytes)\n", bin_len); return 0; }
    if (memcmp(bin, magic, 4) != 0) { printf("BIN: FAIL (header magic %02X %02X %02X %02X != 36 31 46 97)\n", bin[0], bin[1], bin[2], bin[3]); return 0; }
    printf("BIN: header magic 36 31 46 97 : PASS\n");
    ULONG crc = crc32_zlib(bin + 0x4000, 0x60000);
    ULONG hdr_crc = (ULONG)bin[0x10] | ((ULONG)bin[0x11] << 8) |
                    ((ULONG)bin[0x12] << 16) | ((ULONG)bin[0x13] << 24);
    int ok = (crc == hdr_crc);
    printf("BIN: CRC32[0x4000,+0x60000) = 0x%08lX vs header field 0x%08lX : %s\n",
           (unsigned long)crc, (unsigned long)hdr_crc, ok ? "PASS" : "FAIL");
    fflush(stdout);
    return ok;
}

/* ------------------------------------------------------------------ */
/* VERIFY-ONLY mode                                                   */
/* ------------------------------------------------------------------ */

/* Config-page state: 1 = stock backup page, 2 = patched page,
 * 0 = read error, -1 = neither (unexpected content). */
static int config_page_state(HANDLE h, UCHAR *sense, UCHAR *page_out /*0x800 or NULL*/)
{
    UCHAR *win = (UCHAR *)malloc(0x1000);
    if (!win) return 0;
    int rc = rtk_read(h, 0x92, CONF_ADDR, win, 0x1000, sense);
    if (rc != RTK_OK) { free(win); return 0; }
    if (page_out) memcpy(page_out, win + CONF_OFF, CONF_LEN);
    char hex[65]; sha256_hex(win + CONF_OFF, CONF_LEN, hex);
    free(win);
    if (STOCK_PAGE_SHA256[0] && strcmp(hex, STOCK_PAGE_SHA256) == 0) return 1;
    if (PATCHED_PAGE_SHA256[0] && strcmp(hex, PATCHED_PAGE_SHA256) == 0) return 2;
    printf("CONFIG PAGE: sha256 %s matches NEITHER stock nor patched page file\n", hex);
    return -1;
}

/* Serial field: 12 UTF-16LE chars at page offset 0x39. */
static void page_serial_read(const UCHAR *page, char out[13])
{
    for (int i = 0; i < 12; i++) {
        UCHAR lo = page[0x39 + 2*i], hi = page[0x39 + 2*i + 1];
        out[i] = (hi == 0 && lo >= 0x20 && lo < 0x7F) ? (char)lo : '?';
    }
    out[12] = 0;
}
static int page_serial_equals(const UCHAR *page, const char *want)
{
    char got[13]; page_serial_read(page, got);
    return strcmp(got, want) == 0;
}

/* Dump segment A and compare page-by-page against the bin.
 * match[i] (i in [0,96)) = 1 iff flash page @0xAC020000+i*0x1000
 * equals bin[0x4000+i*0x1000 .. +0x1000). Prints range summary.
 * Returns RTK_OK or the read rc. */
static int segment_a_map(HANDLE h, const UCHAR *bin, UCHAR *sense, int match[96],
                         UCHAR *region_out /*0x60000 or NULL*/)
{
    UCHAR *region = (UCHAR *)malloc(0x60000);
    if (!region) return -1;
    int rc = read_flash_range(h, 0xAC020000UL, region, 0x60000, sense);
    if (rc != RTK_OK) { free(region); return rc; }
    int nmatch = 0;
    for (int i = 0; i < 96; i++) {
        match[i] = (memcmp(region + (size_t)i * 0x1000, bin + 0x4000 + (size_t)i * 0x1000, 0x1000) == 0);
        nmatch += match[i];
    }
    printf("SEGMENT A MAP: %d/96 pages match the target bin\n", nmatch);
    int i = 0;
    while (i < 96) {
        int j = i; while (j + 1 < 96 && match[j + 1] == match[i]) j++;
        printf("  pages %2d..%2d (@0x%08lX..@0x%08lX): %s\n", i, j,
               (unsigned long)(0xAC020000UL + (ULONG)i * 0x1000UL),
               (unsigned long)(0xAC020000UL + (ULONG)j * 0x1000UL),
               match[i] ? "MATCH (target bin)" : "differ");
        i = j + 1;
    }
    fflush(stdout);
    if (region_out) memcpy(region_out, region, 0x60000);
    free(region);
    return RTK_OK;
}

static int do_verify(HANDLE h, const char *bin_path)
{
    UCHAR sense[32];
    int il = run_interlock(h, sense);
    if (!il) { printf("VERIFY: interlock failed - continuing reads are reported but the device identity is NOT confirmed\n"); }
    int st = config_page_state(h, sense, NULL);
    printf("VERIFY config-page state: %s\n",
           st == 1 ? "stock backup page" : st == 2 ? "PATCHED page" :
           st == 0 ? "READ ERROR" : "UNEXPECTED content");

    size_t bin_len = 0; UCHAR *bin = read_file_all(bin_path, &bin_len);
    if (!bin) { printf("BIN: FAIL (cannot open %s)\n", bin_path); return 2; }
    int bv = validate_bin(bin, bin_len);
    if (bv) {
        int match[96];
        int rc = segment_a_map(h, bin, sense, match, NULL);
        if (rc != RTK_OK) { printf("VERIFY segment A dump: FAIL (%s)\n", rc_name(rc)); if (rc == RTK_SENSE) print_sense(sense); free(bin); return 2; }
    }
    UCHAR *window = (UCHAR *)malloc(0x4000);
    if (window) {
        int rc = read_flash_range(h, 0xAC004000UL, window, 0x4000, sense);
        if (rc == RTK_OK) {
            if (write_file_all("window-AC004000.bin", window, 0x4000) == 0) {
                char hex[65]; sha256_hex(window, 0x4000, hex);
                printf("READBACK window 0xAC004000 len 0x4000 -> window-AC004000.bin sha256 %s\n", hex);
            }
        }
        free(window);
    }
    free(bin);
    printf("VERIFY SUMMARY: interlock=%s config-state=%d bin=%s\n",
           il ? "PASS" : "FAIL", st, bv ? "PASS" : "FAIL");
    fflush(stdout);
    return (il && bv && (st == 1 || st == 2)) ? 0 : 2;
}

/* ------------------------------------------------------------------ */
/* WRITE path (explicit write flags only; unreachable in verify-only */
/* mode). Emissions: E3/0x10 + E3/0x11 (write), E2/0x92 (unlock /    */
/* readback).                                                         */
/* ------------------------------------------------------------------ */

/* get_fw_max_bufSize: RTK 0xCA @ addr 2, data-in 4 bytes; the
 * returned value is clamped to [0x1000, 0x10000] exactly as the
 * vendor clamps it. NOTE: the ROM personality refuses 0xCA, so
 * the ROM-mode finish path does not use this; it is retained for
 * Flash-personality completeness. Returns the rtk_read rc;
 * *out is set only on RTK_OK. */
static int get_fw_max_bufsize(HANDLE h, UCHAR *sense, ULONG *out)
{
    ULONG val = 0;
    int rc = rtk_read(h, 0xCA, 2, &val, 4, sense);
    if (rc != RTK_OK) return rc;
    ULONG raw = val;
    if (val > 0x10000UL) val = 0x10000UL;
    if (val < 0x1000UL) val = 0x1000UL;
    printf("FLASH step3.5: get_fw_max_bufSize raw=0x%08lX clamped=0x%08lX\n",
           (unsigned long)raw, (unsigned long)val);
    fflush(stdout);
    *out = val;
    return rc;
}

static UCHAR w_cdb(UCHAR *cdb, UCHAR rtk_cmd, ULONG addr, ULONG len)
{
    memset(cdb, 0, 16);
    cdb[0] = 0xE3;
    cdb[4] = rtk_cmd;
    cdb[8]  = (UCHAR)(addr & 0xFF);
    cdb[9]  = (UCHAR)((addr >> 8) & 0xFF);
    cdb[10] = (UCHAR)((addr >> 16) & 0xFF);
    cdb[11] = (UCHAR)((addr >> 24) & 0xFF);
    cdb[12] = (UCHAR)(len & 0xFF);
    cdb[13] = (UCHAR)((len >> 8) & 0xFF);
    cdb[14] = (UCHAR)((len >> 16) & 0xFF);
    cdb[15] = (UCHAR)((len >> 24) & 0xFF);
    return 16;
}

/* unlock9: the ROM-mode unlock — ONE exact-length E2/0x92 read
 * @0xAC004000 len 0x60, with NO boot-mode gate and NO E2/0xA6
 * (0xA6 is once-only/flaky in ROM mode). Measured: E2/0x92 reads
 * of any length are fully serviced in this ROM state, and the
 * E3 latch is accepted after this exact-length read. Returns an
 * RTK_* code. */
static int unlock9(HANDLE h, UCHAR *sense)
{
    UCHAR buf[0x60];
    memset(buf, 0, sizeof(buf));
    int rc = rtk_read(h, 0x92, 0xAC004000UL, buf, 0x60, sense);
    fprintf(stderr, "  UNLOCK9: RTK 0x92 @0xAC004000 len 0x60 -> %s\n", rc_name(rc));
    if (rc == RTK_SENSE) print_sense(sense);
    return rc;
}

/* write_flash for one full page-aligned chunk. Our runs are always
 * full-page aligned, so valid_len == buf_size == len and the vendor
 * read-modify-write branch can never trigger — asserted. */
static int g_pages_written = 0;   /* pacing/progress counter */

static int write_flash_page(HANDLE h, ULONG aligned_addr, const UCHAR *data, ULONG len)
{
    if ((aligned_addr & 0xFFF) != 0 || len != 0x1000) {
        fprintf(stderr, "ASSERT FAIL: write_flash_page requires page-aligned addr and len==0x1000 (addr=0x%08lX len=%lu)\n",
                (unsigned long)aligned_addr, (unsigned long)len);
        return -1;
    }
    /* Write-range assert: the established map ONLY — header/
     * config window [0xAC004000,0xAC008000) and segment A
     * [0xAC020000,0xAC080000). The golden region and everything
     * else are never written. */
    if (!((aligned_addr >= 0xAC004000UL && aligned_addr < 0xAC008000UL) ||
          (aligned_addr >= 0xAC020000UL && aligned_addr < 0xAC080000UL))) {
        fprintf(stderr, "ASSERT FAIL: write target 0x%08lX outside the established map; refusing\n",
                (unsigned long)aligned_addr);
        return -1;
    }
    UCHAR cdb[16]; UCHAR sense[32];
    /* unlock9 before every latch (per-page unlock discipline,
     * ROM form). On unlock failure the latch is NOT
     * emitted and the failure propagates as this page's write
     * failure. */
    int urc = unlock9(h, sense);
    if (urc != RTK_OK) {
        fprintf(stderr, "  write_flash: unlock9 failed (rc=%d); latch NOT emitted\n", urc);
        return urc;
    }
    /* Phase 1: RTK 0x10, payload = 4-byte LE aligned address */
    UCHAR addr_le[4] = {(UCHAR)(aligned_addr & 0xFF), (UCHAR)((aligned_addr >> 8) & 0xFF),
                        (UCHAR)((aligned_addr >> 16) & 0xFF), (UCHAR)((aligned_addr >> 24) & 0xFF)};
    UCHAR cl = w_cdb(cdb, 0x10, aligned_addr, 4);
    int rc = spt_exec(h, cdb, cl, addr_le, 4, 0, RTK_TIMEOUT_MS, sense);
    fprintf(stderr, "  write_flash phase1 RTK 0x10 @0x%08lX -> %s\n", (unsigned long)aligned_addr, rc_name(rc));
    if (rc != RTK_OK) { if (rc == RTK_SENSE) print_sense(sense); return rc; }
    /* Phase 2: RTK 0x11, addr field 0, payload = chunk bytes */
    cl = w_cdb(cdb, 0x11, 0, len);
    rc = spt_exec(h, cdb, cl, (void *)data, len, 0, RTK_TIMEOUT_MS, sense);
    fprintf(stderr, "  write_flash phase2 RTK 0x11 len=%lu -> %s\n", (unsigned long)len, rc_name(rc));
    if (rc != RTK_OK && rc == RTK_SENSE) print_sense(sense);
    if (rc == RTK_OK) {
        /* Pacing (our own precaution — see header): 250 ms
         * after every successfully written page; after every 16
         * pages, a progress line plus a 3 s pause. Failed writes
         * return without pacing. */
        g_pages_written++;
        Sleep(250);
        if ((g_pages_written % 16) == 0) {
            printf("FLASH PROGRESS: %d pages written (last @0x%08lX)\n",
                   g_pages_written, (unsigned long)aligned_addr);
            fflush(stdout);
            Sleep(3000);
        }
    }
    return rc;
}

/* One region chunk (page-split beneath) with readback + memcmp
 * and <=3 attempts. */
static int write_region_chunk(HANDLE h, ULONG addr_ac, const UCHAR *data, ULONG len, UCHAR *sense)
{
    UCHAR *rb = (UCHAR *)malloc(len);
    if (!rb) return -1;
    int result = -1;
    for (int attempt = 1; attempt <= 3; attempt++) {
        ULONG done = 0; int wrc = RTK_OK;
        while (done < len) {
            ULONG chunk = len - done; if (chunk > 0x1000) chunk = 0x1000;
            wrc = write_flash_page(h, addr_ac + done, data + done, chunk);
            if (wrc != RTK_OK) break;
            done += chunk;
        }
        if (wrc != RTK_OK) { fprintf(stderr, "  chunk @0x%08lX attempt %d: write failed (%s)\n", (unsigned long)addr_ac, attempt, rc_name(wrc)); result = wrc; continue; }
        int rrc = read_flash_range(h, addr_ac, rb, len, sense);
        if (rrc != RTK_OK) { fprintf(stderr, "  chunk @0x%08lX attempt %d: readback failed (%s)\n", (unsigned long)addr_ac, attempt, rc_name(rrc)); result = rrc; continue; }
        if (memcmp(rb, data, len) == 0) { result = RTK_OK; break; }
        fprintf(stderr, "  chunk @0x%08lX attempt %d: readback MISMATCH\n", (unsigned long)addr_ac, attempt);
        result = -2;
    }
    free(rb); return result;
}

/* ------------------------------------------------------------------ */
/* PHASE 1 (--test1): ONE page — the next unwritten payload page —    */
/* single write attempt, readback byte-verify, NO retry. Any failure  */
/* is reported precisely (rc + SPTFAIL diagnostics + sense on stderr) */
/* and the run stops: that outcome routes the problem to a            */
/* different, undocumented write dialect.                             */
/* ------------------------------------------------------------------ */
static int do_test1(HANDLE h, const char *bin_path)
{
    UCHAR sense[32];
    if (!run_interlock(h, sense)) { printf("TEST1 ABORT: interlock failed; zero writes issued\n"); return 2; }
    int st = config_page_state(h, sense, NULL);
    if (st != 1) { printf("TEST1 ABORT: config page state %d != stock(1); zero writes issued\n", st); return 2; }
    printf("TEST1: config page = stock backup page : PASS\n");
    size_t bin_len = 0; UCHAR *bin = read_file_all(bin_path, &bin_len);
    if (!bin) { printf("TEST1 ABORT: cannot open bin %s\n", bin_path); return 2; }
    if (!validate_bin(bin, bin_len)) { printf("TEST1 ABORT: bin validation failed; zero writes issued\n"); free(bin); return 2; }

    int match[96];
    int rc = segment_a_map(h, bin, sense, match, NULL);
    if (rc != RTK_OK) { printf("TEST1 ABORT: segment A dump failed (%s); zero writes issued\n", rc_name(rc)); free(bin); return 2; }
    /* Frontier: highest page index NOT matching the bin. Require a
     * clean suffix: every page above the frontier matches, and at
     * least one page (the top block) already matches — the known
     * mixed state. Anything else is an anomaly: report, no write. */
    int frontier = -1;
    for (int i = 95; i >= 0; i--) if (!match[i]) { frontier = i; break; }
    if (frontier < 0) { printf("TEST1: segment A already fully matches the bin; nothing to test\n"); free(bin); return 0; }
    if (frontier == 95) { printf("TEST1 ABORT: top page does not match bin — unexpected map; zero writes issued\n"); free(bin); return 2; }
    ULONG addr = 0xAC020000UL + (ULONG)frontier * 0x1000UL;
    const UCHAR *data = bin + 0x4000 + (size_t)frontier * 0x1000;
    printf("TEST1: next unwritten page = index %d @0x%08lX (bin offset 0x%lX)\n",
           frontier, (unsigned long)addr, (unsigned long)(0x4000UL + (ULONG)frontier * 0x1000UL));
    fflush(stdout);

    /* Exactly ONE write attempt. write_flash_page performs unlock9
     * -> E3/0x10 latch -> E3/0x11 data, with full SPTFAIL/sense
     * diagnostics on stderr. */
    rc = write_flash_page(h, addr, data, 0x1000);
    if (rc != RTK_OK) {
        printf("TEST1 RESULT: WRITE REJECTED/FAILED rc=%d (%s) @0x%08lX — see SPTFAIL/sense lines above. No retry (per brief).\n",
               rc, rc_name(rc), (unsigned long)addr);
        /* Liveness: is the device still answering? */
        UCHAR inq[36]; UCHAR s2[32];
        int irc = rtk_inquiry(h, inq, s2);
        printf("TEST1 POST-FAIL INQUIRY: %s\n", rc_name(irc));
        free(bin); return 3;
    }
    /* Readback byte-verify */
    UCHAR *rb = (UCHAR *)malloc(0x1000);
    if (!rb) { free(bin); return 2; }
    rc = read_flash_range(h, addr, rb, 0x1000, sense);
    if (rc != RTK_OK) {
        printf("TEST1 RESULT: write returned OK but READBACK FAILED (%s) @0x%08lX\n", rc_name(rc), (unsigned long)addr);
        free(rb); free(bin); return 3;
    }
    if (memcmp(rb, data, 0x1000) != 0) {
        ULONG first = 0; while (first < 0x1000 && rb[first] == data[first]) first++;
        printf("TEST1 RESULT: READBACK MISMATCH @0x%08lX (first diff at +0x%03lX: wrote %02X read %02X)\n",
               (unsigned long)addr, (unsigned long)first, data[first], rb[first]);
        free(rb); free(bin); return 3;
    }
    printf("TEST1 RESULT: PASS — page @0x%08lX written and readback byte-identical. "
           "The ROM accepts the mode-2 E3 dialect (unlock9 + 0x10/0x11).\n", (unsigned long)addr);
    fflush(stdout);
    free(rb); free(bin);
    return 0;
}

/* ------------------------------------------------------------------ */
/* PHASE 2 (--finish): remaining payload pages (reverse order) ->     */
/* patched config page -> header/commit window LAST -> attestation.   */
/* ------------------------------------------------------------------ */
static int do_finish(HANDLE h, const char *bin_path, const char *page_path)
{
    UCHAR sense[32];
    /* Step 0 (host-side): patched page hash gate */
    size_t page_len = 0; UCHAR *page = read_file_all(page_path, &page_len);
    if (!page) { printf("FINISH ABORT step0: cannot open patched page %s\n", page_path); return 2; }
    if (page_len != 0x800) { printf("FINISH ABORT step0: patched page size %zu != 0x800\n", page_len); free(page); return 2; }
    char hex[65]; sha256_hex(page, page_len, hex);
    strcpy(PATCHED_PAGE_SHA256, hex);   /* runtime identity for later state checks */
    printf("FINISH step0: patched page sha256 %s\n", hex);
    char serial0[13]; page_serial_read(page, serial0);
    printf("FINISH step0: patched page serial field = %s\n", serial0);
    if (EXPECT_SERIAL && !page_serial_equals(page, EXPECT_SERIAL)) {
        printf("FINISH ABORT step0: patched page serial %s != --expect-serial %s\n", serial0, EXPECT_SERIAL);
        free(page); return 2;
    }

    if (!run_interlock(h, sense)) { printf("FINISH ABORT step1: interlock failed; zero writes issued\n"); free(page); return 2; }
    int st = config_page_state(h, sense, NULL);
    if (st != 1 && st != 2) { printf("FINISH ABORT step2: config page state %d (want stock 1 or patched 2); zero writes issued\n", st); free(page); return 2; }
    printf("FINISH step2: config page state = %s : PASS\n", st == 1 ? "stock" : "patched (resume)");
    size_t bin_len = 0; UCHAR *bin = read_file_all(bin_path, &bin_len);
    if (!bin) { printf("FINISH ABORT step3: cannot open bin %s\n", bin_path); free(page); return 2; }
    if (!validate_bin(bin, bin_len)) { printf("FINISH ABORT step3: bin validation failed; zero writes issued\n"); free(bin); free(page); return 2; }

    /* Step 4: remaining segment-A payload pages, REVERSE order
     * (descending page index), each chunk write+readback-verified
     * with the <=3-attempt discipline and pacing. */
    int match[96];
    int rc = segment_a_map(h, bin, sense, match, NULL);
    if (rc != RTK_OK) { printf("FINISH ABORT step4: segment A dump failed (%s); zero writes issued\n", rc_name(rc)); free(bin); free(page); return 2; }
    int remaining = 0; for (int i = 0; i < 96; i++) remaining += !match[i];
    printf("FINISH step4: %d payload pages remain; writing in reverse order\n", remaining);
    fflush(stdout);
    for (int i = 95; i >= 0; i--) {
        if (match[i]) continue;
        ULONG addr = 0xAC020000UL + (ULONG)i * 0x1000UL;
        rc = write_region_chunk(h, addr, bin + 0x4000 + (size_t)i * 0x1000, 0x1000, sense);
        if (rc != RTK_OK) {
            printf("FINISH ABORT step4: payload page index %d @0x%08lX failed after retries (rc=%d)\n",
                   i, (unsigned long)addr, rc);
            free(bin); free(page); return 2;
        }
        printf("FINISH step4: page index %d @0x%08lX written+verified\n", i, (unsigned long)addr);
        fflush(stdout);
    }
    printf("FINISH MILESTONE: payload complete (segment A fully matches target bin)\n");
    fflush(stdout);

    /* Step 5: patched config page — window RMW (header bytes of the
     * current window are preserved; only the page half changes),
     * verified byte-identical + serial field check. */
    if (st == 2) {
        printf("FINISH step5: config page already patched (resume); re-verifying\n");
    } else {
        printf("FINISH step5: write_pg (window RMW)\n");
        UCHAR *win = (UCHAR *)malloc(0x1000);
        if (!win) { printf("FINISH ABORT step5: out of memory\n"); free(bin); free(page); return 2; }
        rc = rtk_read(h, 0x92, CONF_ADDR, win, 0x1000, sense);
        if (rc != RTK_OK) { printf("FINISH ABORT step5: window read failed (%s)\n", rc_name(rc)); free(win); free(bin); free(page); return 2; }
        memcpy(win + CONF_OFF, page, CONF_LEN);
        rc = write_region_chunk(h, CONF_ADDR, win, 0x1000, sense);
        free(win);
        if (rc != RTK_OK) { printf("FINISH ABORT step5: window write failed after retries (rc=%d)\n", rc); free(bin); free(page); return 2; }
    }
    {
        UCHAR pg[0x800];
        int st2 = config_page_state(h, sense, pg);
        if (st2 != 2) { printf("FINISH ABORT step5: post-write config page state %d != patched(2)\n", st2); free(bin); free(page); return 2; }
        if (memcmp(pg, page, 0x800) != 0) { printf("FINISH ABORT step5: config page readback != patched page bytes\n"); free(bin); free(page); return 2; }
        char serial5[13]; page_serial_read(pg, serial5);
        if (EXPECT_SERIAL && !page_serial_equals(pg, EXPECT_SERIAL)) { printf("FINISH ABORT step5: config page serial %s != --expect-serial %s\n", serial5, EXPECT_SERIAL); free(bin); free(page); return 2; }
        printf("FINISH MILESTONE: config verified (byte-identical to patched page; serial = %s)\n", serial5);
        fflush(stdout);
    }

    /* Step 6: header/commit window LAST (segment B). Pages
     * 0xAC005000..0xAC007000 come straight from bin[0x1000..0x4000);
     * the first window page is written as bin[0..0x800) spliced
     * with the patched config page, so the commit cannot clobber
     * step 5. Net final window == segment-B content with the patched
     * config page spliced in, the commit as the last structural write. */
    printf("FINISH step6: header/commit (segment B)\n");
    for (ULONG off = 0x1000; off < 0x4000; off += 0x1000) {
        ULONG addr = 0xAC004000UL + off;
        rc = write_region_chunk(h, addr, bin + off, 0x1000, sense);
        if (rc != RTK_OK) { printf("FINISH ABORT step6: window page @0x%08lX failed after retries (rc=%d)\n", (unsigned long)addr, rc); free(bin); free(page); return 2; }
        printf("FINISH step6: window page @0x%08lX written+verified\n", (unsigned long)addr);
        fflush(stdout);
    }
    {
        UCHAR *expwin = (UCHAR *)malloc(0x4000);
        UCHAR *rbwin = (UCHAR *)malloc(0x4000);
        if (!expwin || !rbwin) { printf("FINISH ABORT step6: out of memory\n"); free(bin); free(page); return 2; }
        memcpy(expwin, bin, 0x4000);
        memcpy(expwin + CONF_OFF, page, CONF_LEN);
        rc = write_region_chunk(h, CONF_ADDR, expwin, 0x1000, sense);
        if (rc != RTK_OK) { printf("FINISH ABORT step6: commit page @0xAC004000 failed after retries (rc=%d)\n", rc); free(expwin); free(rbwin); free(bin); free(page); return 2; }
        printf("FINISH step6: commit page @0xAC004000 (header + patched page) written+verified\n");
        rc = read_flash_range(h, 0xAC004000UL, rbwin, 0x4000, sense);
        if (rc != RTK_OK) { printf("FINISH ABORT step6: full window readback failed (%s)\n", rc_name(rc)); free(expwin); free(rbwin); free(bin); free(page); return 2; }
        if (memcmp(rbwin, expwin, 0x4000) != 0) {
            ULONG first = 0; while (first < 0x4000 && rbwin[first] == expwin[first]) first++;
            printf("FINISH ABORT step6: full window mismatch at +0x%03lX (wrote %02X read %02X)\n",
                   (unsigned long)first, expwin[first], rbwin[first]);
            free(expwin); free(rbwin); free(bin); free(page); return 2;
        }
        free(expwin); free(rbwin);
        printf("FINISH MILESTONE: header committed (full 0x4000 window verified)\n");
        fflush(stdout);
    }

    /* Step 7: final attestation — full segment A diff, config hash,
     * E2/0xA5 header read, INQUIRY liveness. */
    printf("FINISH step7: final attestation\n");
    {
        int match2[96];
        rc = segment_a_map(h, bin, sense, match2, NULL);
        if (rc != RTK_OK) { printf("FINISH ATTEST: segment A dump failed (%s)\n", rc_name(rc)); free(bin); free(page); return 2; }
        int bad = 0; for (int i = 0; i < 96; i++) bad += !match2[i];
        printf("FINISH ATTEST: segment A pages differing from target bin: %d (want 0)\n", bad);
        if (bad) { free(bin); free(page); return 2; }
    }
    {
        int st3 = config_page_state(h, sense, NULL);
        printf("FINISH ATTEST: config page state = %d (want 2 = patched)\n", st3);
        if (st3 != 2) { free(bin); free(page); return 2; }
    }
    {
        UCHAR hdr[20]; memset(hdr, 0, sizeof(hdr));
        rc = rtk_read(h, 0xA5, 0, hdr, sizeof(hdr), sense);
        if (rc != RTK_OK) { printf("FINISH ATTEST: E2/0xA5 read failed (%s)\n", rc_name(rc)); free(bin); free(page); return 2; }
        ULONG dw[5];
        for (int i = 0; i < 5; i++)
            dw[i] = (ULONG)hdr[i*4] | ((ULONG)hdr[i*4+1] << 8) | ((ULONG)hdr[i*4+2] << 16) | ((ULONG)hdr[i*4+3] << 24);
        ULONG bw[3];
        for (int i = 0; i < 3; i++) {
            const UCHAR *p = bin + 0x4C + (size_t)i * 4;
            bw[i] = (ULONG)p[0] | ((ULONG)p[1] << 8) | ((ULONG)p[2] << 16) | ((ULONG)p[3] << 24);
        }
        printf("FINISH ATTEST: E2/0xA5 FW header = %lu.%lu.%lu (want %lu.%lu.%lu from bin header) build-dw 0x%08lX\n",
               (unsigned long)dw[0], (unsigned long)dw[1], (unsigned long)dw[2],
               (unsigned long)bw[0], (unsigned long)bw[1], (unsigned long)bw[2], (unsigned long)dw[3]);
        if (!(dw[0] == bw[0] && dw[1] == bw[1] && dw[2] == bw[2])) {
            printf("FINISH ATTEST: FW header does NOT match the target bin — reporting as-is\n");
            free(bin); free(page); return 2;
        }
    }
    {
        UCHAR inq[36]; UCHAR s2[32];
        rc = rtk_inquiry(h, inq, s2);
        char product[32]; inq_field(inq, 16, 16, product, sizeof(product));
        printf("FINISH ATTEST: INQUIRY %s, product \"%s\" (ROM personality persists until replug, by design)\n",
               rc_name(rc), rc == RTK_OK ? product : "?");
    }
    free(bin); free(page);
    printf("FINISH COMPLETE: unit repaired in flash (target firmware + patched config). "
           "Boot to PID 9210 requires a physical replug (human step).\n");
    fflush(stdout);
    return 0;
}

/* ------------------------------------------------------------------ */
/* main — mode gate: writes are reachable ONLY under an explicit      */
/* write flag (--test1 / --finish) AND a supplied --uuid.             */
/* ------------------------------------------------------------------ */

static void usage(const char *argv0)
{
    fprintf(stderr, "usage: %s <driveNumber> [options] [firmwareBin]\n", argv0);
    fprintf(stderr, "  default: VERIFY-ONLY (no writes; ROM interlock + live page map).\n");
    fprintf(stderr, "  --test1 <bin>          write ONE next-unwritten payload page (single attempt).\n");
    fprintf(stderr, "  --finish <bin> <page>  full repair (payload -> config -> header/commit -> attest).\n");
    fprintf(stderr, "  --uuid 0xXXXXXXXX      expected efuse UUID (REQUIRED for write modes).\n");
    fprintf(stderr, "  --expect-fw A.B.C      expected resident firmware version (interlock).\n");
    fprintf(stderr, "  --stock-page <file>    2048-byte stock config page (state identification).\n");
    fprintf(stderr, "  --expect-serial <str>  serial the patched config page must carry.\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) { usage(argv[0]); return 64; }
    DWORD num = (DWORD)strtoul(argv[1], NULL, 10);
    int mode = 0; /* 0=verify 1=test1 2=finish */
    const char *bin_path = "firmware.bin";
    const char *page_path = NULL;
    const char *stock_path = NULL;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--test1") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "--test1 requires <bin>\n"); return 64; }
            mode = 1; bin_path = argv[i + 1]; i += 1;
        } else if (strcmp(argv[i], "--finish") == 0) {
            if (i + 2 >= argc) { fprintf(stderr, "--finish requires <bin> <patchedPage>\n"); return 64; }
            mode = 2; bin_path = argv[i + 1]; page_path = argv[i + 2]; i += 2;
        } else if (strcmp(argv[i], "--uuid") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "--uuid requires a value\n"); return 64; }
            EXP_UUID = strtoul(argv[i + 1], NULL, 0); i += 1;
        } else if (strcmp(argv[i], "--expect-fw") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "--expect-fw requires A.B.C\n"); return 64; }
            unsigned a = 0, b = 0, c = 0;
            if (sscanf(argv[i + 1], "%u.%u.%u", &a, &b, &c) != 3) {
                fprintf(stderr, "--expect-fw: bad version \"%s\"\n", argv[i + 1]);
                return 64;
            }
            EXP_FW_MAJ = a; EXP_FW_MIN = b; EXP_FW_PAT = c; EXP_FW_SET = 1; i += 1;
        } else if (strcmp(argv[i], "--stock-page") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "--stock-page requires <file>\n"); return 64; }
            stock_path = argv[i + 1]; i += 1;
        } else if (strcmp(argv[i], "--expect-serial") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "--expect-serial requires <str>\n"); return 64; }
            EXPECT_SERIAL = argv[i + 1]; i += 1;
        } else {
            bin_path = argv[i];
        }
    }
    if (mode != 0 && EXP_UUID == 0) {
        fprintf(stderr, "REFUSING to write: --uuid is required for write modes (unit identity interlock).\n");
        return 64;
    }
    if (stock_path) {
        size_t n = 0; UCHAR *sp = read_file_all(stock_path, &n);
        if (!sp || n != 0x800) {
            fprintf(stderr, "--stock-page: cannot read a 2048-byte page from %s\n", stock_path);
            if (sp) free(sp);
            return 64;
        }
        sha256_hex(sp, n, STOCK_PAGE_SHA256);
        free(sp);
        printf("stock config page sha256: %s\n", STOCK_PAGE_SHA256);
        fflush(stdout);
    }
    char path[MAX_PATH];
    HANDLE h = open_phys(num, path, sizeof(path));
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "cannot open %s (err %lu)\n", path, GetLastError());
        return 1;
    }
    printf("opened %s  mode=%s\n", path,
           mode == 2 ? "FINISH (write)" : mode == 1 ? "TEST1 (one page write)" : "VERIFY-ONLY (no writes)");
    fflush(stdout);
    int rc;
    if (mode == 2)      rc = do_finish(h, bin_path, page_path);  /* mode gate: write call sites */
    else if (mode == 1) rc = do_test1(h, bin_path);
    else                rc = do_verify(h, bin_path);
    CloseHandle(h);
    return rc;
}
