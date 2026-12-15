#include "tpm.h"

#ifndef EV_EFI_ACTION
#define EV_EFI_ACTION 0x80000007U
#endif
#ifndef EV_EFI_BOOT_SERVICES_DRIVER
#define EV_EFI_BOOT_SERVICES_DRIVER 0x80000004U
#endif
#ifndef EV_EFI_RUNTIME_SERVICES_DRIVER
#define EV_EFI_RUNTIME_SERVICES_DRIVER 0x80000005U
#endif

static inline BOOL match_et(uint32_t actual, uint32_t expected_standard) {
    return (actual == expected_standard);
}

static BOOL match_unicode_name(const uint8_t* ptr, size_t num_chars, const wchar_t* expected, size_t expected_len) {
    if (num_chars < expected_len) return FALSE;
    for (size_t i = 0; i < expected_len; ++i) {
        wchar_t ch = (wchar_t)(ptr[i * 2] | (ptr[i * 2 + 1] << 8));
        if (ch != expected[i]) return FALSE;
    }
    return TRUE;
}

static BOOL str_contains_ci(const char* haystack, const char* needle) {
    if (!haystack || !needle || !needle[0]) return FALSE;
    size_t nl = strlen(needle);
    size_t hl = strlen(haystack);
    if (nl > hl) return FALSE;
    for (size_t i = 0; i <= hl - nl; i++) {
        if (_strnicmp(haystack + i, needle, nl) == 0) return TRUE;
    }
    return FALSE;
}

static void format_guid_str(const uint8_t g[16], char out[40]) {
    uint32_t d1 = 0;
    uint16_t d2 = 0, d3 = 0;
    memcpy(&d1, g, 4);
    memcpy(&d2, g + 4, 2);
    memcpy(&d3, g + 6, 2);
    StringCchPrintfA(out, 40, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
}

static void format_utf16_ascii(const uint8_t* ptr, uint64_t num_chars, char* out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    out[0] = '\0';
    if (!ptr || num_chars == 0) return;
    size_t j = 0;
    for (uint64_t i = 0; i < num_chars && j + 1 < out_cap; i++) {
        uint16_t ch = (uint16_t)(ptr[i * 2] | (ptr[i * 2 + 1] << 8));
        if (ch == 0) break;
        out[j++] = (ch >= 0x20 && ch <= 0x7E) ? (char)ch : '?';
    }
    out[j] = '\0';
}

static void format_sha1_hex(const BYTE sha1[20], char out[41]) {
    for (int i = 0; i < 20; i++) {
        StringCchPrintfA(out + i * 2, 3, "%02X", sha1[i]);
    }
    out[40] = '\0';
}

static BOOL inspect_efi_device_path_types(const uint8_t* dp, size_t dp_len, BOOL* out_has_disk_or_file, BOOL* out_has_net) {
    if (out_has_disk_or_file) *out_has_disk_or_file = FALSE;
    if (out_has_net) *out_has_net = FALSE;
    if (!dp || dp_len == 0) return TRUE;

    size_t off = 0;
    while (off + 4 <= dp_len) {
        uint8_t dp_type = dp[off];
        uint8_t dp_sub = dp[off + 1];
        uint16_t node_len = (uint16_t)(dp[off + 2] | (dp[off + 3] << 8));
        if (node_len < 4 || node_len > dp_len - off) return FALSE;
        if (dp_type == 0x7F && dp_sub == 0xFF) break;

        if (dp_type == 0x03 && (dp_sub == 0x0B || dp_sub == 0x0C || dp_sub == 0x18)) {
            if (out_has_net) *out_has_net = TRUE;
        }
        else if (dp_type == 0x04 && (dp_sub == 0x01 || dp_sub == 0x02 || dp_sub == 0x04)) {
            if (out_has_disk_or_file) *out_has_disk_or_file = TRUE;
        }
        off += node_len;
    }
    return TRUE;
}

static BOOL is_shim_guid(const uint8_t* guid16) {
    if (!guid16) return FALSE;
    static const uint8_t shim_gv_guid[16] = {
        0x50, 0xAB, 0x5D, 0x60, 0x46, 0xE0, 0x00, 0x43,
        0xAB, 0xB6, 0x3D, 0xD8, 0x10, 0xDD, 0x8B, 0x23
    };
    static const uint8_t shim_lock_guid[16] = {
        0x50, 0xAC, 0x5D, 0x60, 0x84, 0x37, 0x52, 0x46,
        0xB2, 0xA7, 0x71, 0x7E, 0x91, 0xD3, 0xDA, 0x77
    };
    return (memcmp(guid16, shim_gv_guid, 16) == 0 || memcmp(guid16, shim_lock_guid, 16) == 0);
}

typedef struct {
    BYTE(*items)[20];
    uint32_t count;
    uint32_t cap;
    BOOL oom;
} DB_SHA1_LIST;

static void db_sha1_list_free(DB_SHA1_LIST* list) {
    if (!list) return;
    if (list->items) free(list->items);
    list->items = NULL;
    list->count = 0;
    list->cap = 0;
    list->oom = FALSE;
}

static void db_sha1_list_push(DB_SHA1_LIST* list, const BYTE sha1[20]) {
    if (!list || !sha1 || list->oom) return;
    for (uint32_t i = 0; i < list->count; i++) {
        if (memcmp(list->items[i], sha1, 20) == 0) return;
    }
    if (list->count >= list->cap) {
        uint32_t new_cap = (list->cap == 0) ? 16 : (list->cap * 2);
        if (new_cap > 4096) {
            list->oom = TRUE;
            return;
        }
        BYTE(*tmp)[20] = (BYTE(*)[20])realloc(list->items, (size_t)new_cap * 20);
        if (!tmp) {
            list->oom = TRUE;
            return;
        }
        list->items = tmp;
        list->cap = new_cap;
    }
    memcpy(list->items[list->count], sha1, 20);
    list->count++;
}

static BOOL db_sha1_list_contains(const DB_SHA1_LIST* list, const BYTE sha1[20]) {
    if (!list || !sha1) return FALSE;
    for (uint32_t i = 0; i < list->count; i++) {
        if (memcmp(list->items[i], sha1, 20) == 0) return TRUE;
    }
    return FALSE;
}

static BOOL pk_cert_has_disallowed_linux_marker(const char* s) {
    if (!s || !s[0]) return FALSE;
    static const char* const disallowed[] = {
        "sbctl", "Red Hat", "Canonical", "Ubuntu", "Fedora",
        "Debian", "openSUSE", "SUSE Linux", "Arch Linux",
        "Snakeoil", "OVMF", "QEMU"
    };
    for (size_t i = 0; i < sizeof(disallowed) / sizeof(disallowed[0]); i++) {
        if (str_contains_ci(s, disallowed[i])) return TRUE;
    }
    return FALSE;
}

static BOOL pk_cert_has_test_warning_marker(const char* s) {
    if (!s || !s[0]) return FALSE;
    return (str_contains_ci(s, "DO NOT TRUST") || str_contains_ci(s, "DO NOT SHIP"));
}

static BOOL check_pk_entry_clean(const uint8_t* var_data, uint64_t data_len, BOOL* out_test_pk_warning) {
    if (out_test_pk_warning) *out_test_pk_warning = FALSE;
    if (!var_data || data_len < 28) return FALSE;

    static const uint8_t efi_cert_x509_guid[16] = {
        0xA1, 0x59, 0xC0, 0xA5, 0xE4, 0x94, 0xA7, 0x4A,
        0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72
    };
    static const uint8_t efi_cert_rsa2048_guid[16] = {
        0x3C, 0x57, 0x66, 0xE8, 0x28, 0x35, 0xDB, 0x4D,
        0xC7, 0x14, 0xCC, 0x8F, 0xDF, 0xB9, 0x2A, 0x32
    };

    uint32_t valid_entries = 0;
    size_t offset = 0;
    while (offset + 28 <= data_len) {
        uint32_t list_size = 0, header_size = 0, sig_size = 0;
        memcpy(&list_size, var_data + offset + 16, 4);
        memcpy(&header_size, var_data + offset + 20, 4);
        memcpy(&sig_size, var_data + offset + 24, 4);

        if (list_size < 28 || header_size > list_size - 28 || list_size > data_len - offset || sig_size <= 16) return FALSE;
        uint32_t payload_bytes = list_size - 28 - header_size;
        if ((payload_bytes % sig_size) != 0) return FALSE;

        if (memcmp(var_data + offset, efi_cert_x509_guid, 16) == 0) {
            size_t sig_off = offset + 28 + header_size;
            size_t list_end = offset + list_size;
            while (list_end - sig_off >= sig_size) {
                PCCERT_CONTEXT ctx = CertCreateCertificateContext(
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    var_data + sig_off + 16,
                    (DWORD)(sig_size - 16));
                if (!ctx) return FALSE;

                char subj_simple[256] = { 0 };
                char iss_simple[256] = { 0 };
                char subj_dn[512] = { 0 };
                char iss_dn[512] = { 0 };
                CertGetNameStringA(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, subj_simple, sizeof(subj_simple));
                CertGetNameStringA(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, NULL, iss_simple, sizeof(iss_simple));
                if (ctx->pCertInfo) {
                    CertNameToStrA(X509_ASN_ENCODING, &ctx->pCertInfo->Subject, CERT_X500_NAME_STR, subj_dn, sizeof(subj_dn));
                    CertNameToStrA(X509_ASN_ENCODING, &ctx->pCertInfo->Issuer, CERT_X500_NAME_STR, iss_dn, sizeof(iss_dn));
                }
                CertFreeCertificateContext(ctx);

                if (pk_cert_has_disallowed_linux_marker(subj_simple) ||
                    pk_cert_has_disallowed_linux_marker(iss_simple) ||
                    pk_cert_has_disallowed_linux_marker(subj_dn) ||
                    pk_cert_has_disallowed_linux_marker(iss_dn)) {
                    return FALSE;
                }
                if (out_test_pk_warning && (
                    pk_cert_has_test_warning_marker(subj_simple) ||
                    pk_cert_has_test_warning_marker(iss_simple) ||
                    pk_cert_has_test_warning_marker(subj_dn) ||
                    pk_cert_has_test_warning_marker(iss_dn))) {
                    *out_test_pk_warning = TRUE;
                }
                valid_entries++;
                sig_off += sig_size;
            }
        }
        else if (memcmp(var_data + offset, efi_cert_rsa2048_guid, 16) == 0 && sig_size == 16 + 256) {
            valid_entries += (payload_bytes / sig_size);
        }
        else {
            return FALSE;
        }
        offset += list_size;
    }
    return (offset == data_len && valid_entries > 0);
}

static void inspect_efi_signature_list_kek(const uint8_t* var_data, uint64_t data_len, BOOL* out_has_ms_kek) {
    if (!var_data || data_len < 28 || !out_has_ms_kek) return;

    static const uint8_t efi_cert_x509_guid[16] = {
        0xA1, 0x59, 0xC0, 0xA5, 0xE4, 0x94, 0xA7, 0x4A,
        0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72
    };
    static const uint8_t efi_cert_rsa2048_guid[16] = {
        0x3C, 0x57, 0x66, 0xE8, 0x28, 0x35, 0xDB, 0x4D,
        0xC7, 0x14, 0xCC, 0x8F, 0xDF, 0xB9, 0x2A, 0x32
    };
    static const uint8_t ms_sb_owner_guid[16] = {
        0xBD, 0x9A, 0xFA, 0x77, 0x59, 0x03, 0x32, 0x4D,
        0xBD, 0x60, 0x28, 0xF4, 0xE7, 0x8F, 0x78, 0x4B
    };
    static const BYTE ms_kek_2011_sha1[20] = {
        0x31, 0x59, 0x0B, 0xFD, 0x89, 0xC9, 0xD7, 0x4E, 0xD0, 0x87,
        0xDF, 0xAC, 0x66, 0x33, 0x4B, 0x39, 0x31, 0x25, 0x4B, 0x30
    };
    static const BYTE ms_kek_2023_sha1[20] = {
        0x45, 0x9A, 0xB6, 0xFB, 0x5E, 0x28, 0x4D, 0x27, 0x2D, 0x5E,
        0x3E, 0x6A, 0xBC, 0x8E, 0xD6, 0x63, 0x82, 0x9D, 0x63, 0x2B
    };

    size_t offset = 0;
    while (offset + 28 <= data_len) {
        uint32_t list_size = 0, header_size = 0, sig_size = 0;
        memcpy(&list_size, var_data + offset + 16, 4);
        memcpy(&header_size, var_data + offset + 20, 4);
        memcpy(&sig_size, var_data + offset + 24, 4);

        if (list_size < 28 || header_size > list_size - 28 || list_size > data_len - offset) break;

        if (memcmp(var_data + offset, efi_cert_x509_guid, 16) == 0 && sig_size > 16) {
            size_t sig_off = offset + 28 + header_size;
            size_t list_end = offset + list_size;
            while (list_end - sig_off >= sig_size) {
                PCCERT_CONTEXT ctx = CertCreateCertificateContext(
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    var_data + sig_off + 16,
                    (DWORD)(sig_size - 16));
                if (ctx) {
                    BYTE sha1[20] = { 0 };
                    DWORD cb_sha1 = sizeof(sha1);
                    if (CertGetCertificateContextProperty(ctx, CERT_SHA1_HASH_PROP_ID, sha1, &cb_sha1) && cb_sha1 == 20) {
                        if (memcmp(sha1, ms_kek_2011_sha1, 20) == 0 ||
                            memcmp(sha1, ms_kek_2023_sha1, 20) == 0) {
                            *out_has_ms_kek = TRUE;
                        }
                    }
                    CertFreeCertificateContext(ctx);
                }
                sig_off += sig_size;
            }
        }
        else if (memcmp(var_data + offset, efi_cert_rsa2048_guid, 16) == 0 && sig_size == 16 + 256) {
            size_t sig_off = offset + 28 + header_size;
            size_t list_end = offset + list_size;
            while (list_end - sig_off >= sig_size) {
                if (memcmp(var_data + sig_off, ms_sb_owner_guid, 16) == 0) {
                    *out_has_ms_kek = TRUE;
                }
                sig_off += sig_size;
            }
        }
        offset += list_size;
    }
}

static void inspect_efi_signature_list_db(
    const uint8_t* var_data,
    uint64_t data_len,
    BOOL* out_has_ms_win_cert,
    BOOL* out_has_2011_ms_cert,
    DB_SHA1_LIST* out_db_sha1s)
{
    if (!var_data || data_len < 28) return;

    static const uint8_t efi_cert_x509_guid[16] = {
        0xA1, 0x59, 0xC0, 0xA5, 0xE4, 0x94, 0xA7, 0x4A,
        0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72
    };
    static const BYTE win_uefi_ca_2023_sha1[20] = {
        0x45, 0xA0, 0xFA, 0x32, 0x60, 0x47, 0x73, 0xC8, 0x24, 0x33,
        0xC3, 0xB7, 0xD5, 0x9E, 0x74, 0x66, 0xB3, 0xAC, 0x0C, 0x67
    };
    static const BYTE win_pca_2011_sha1[20] = {
        0x58, 0x0A, 0x6F, 0x4C, 0xC4, 0xE4, 0xB6, 0x69, 0xB9, 0xEB,
        0xDC, 0x1B, 0x2B, 0x3E, 0x08, 0x7B, 0x80, 0xD0, 0x67, 0x8D
    };
    static const BYTE uefi_ca_2011_sha1[20] = {
        0x46, 0xDE, 0xF6, 0x3B, 0x5C, 0xE6, 0x1C, 0xF8, 0xBA, 0x0D,
        0xE2, 0xE6, 0x63, 0x9C, 0x10, 0x19, 0xD0, 0xED, 0x14, 0xF3
    };

    size_t offset = 0;
    while (offset + 28 <= data_len) {
        uint32_t list_size = 0, header_size = 0, sig_size = 0;
        memcpy(&list_size, var_data + offset + 16, 4);
        memcpy(&header_size, var_data + offset + 20, 4);
        memcpy(&sig_size, var_data + offset + 24, 4);

        if (list_size < 28 || header_size > list_size - 28 || list_size > data_len - offset) break;

        if (memcmp(var_data + offset, efi_cert_x509_guid, 16) == 0 && sig_size > 16) {
            size_t sig_off = offset + 28 + header_size;
            size_t list_end = offset + list_size;
            while (list_end - sig_off >= sig_size) {
                PCCERT_CONTEXT ctx = CertCreateCertificateContext(
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    var_data + sig_off + 16,
                    (DWORD)(sig_size - 16));
                if (ctx) {
                    BYTE sha1[20] = { 0 };
                    DWORD cb_sha1 = sizeof(sha1);
                    if (CertGetCertificateContextProperty(ctx, CERT_SHA1_HASH_PROP_ID, sha1, &cb_sha1) && cb_sha1 == 20) {
                        if (out_db_sha1s) db_sha1_list_push(out_db_sha1s, sha1);
                        if (memcmp(sha1, win_uefi_ca_2023_sha1, 20) == 0) {
                            if (out_has_ms_win_cert) *out_has_ms_win_cert = TRUE;
                        }
                        else if (memcmp(sha1, win_pca_2011_sha1, 20) == 0) {
                            if (out_has_ms_win_cert) *out_has_ms_win_cert = TRUE;
                            if (out_has_2011_ms_cert) *out_has_2011_ms_cert = TRUE;
                        }
                        else if (memcmp(sha1, uefi_ca_2011_sha1, 20) == 0) {
                            if (out_has_2011_ms_cert) *out_has_2011_ms_cert = TRUE;
                        }
                    }
                    CertFreeCertificateContext(ctx);
                }
                sig_off += sig_size;
            }
        }
        offset += list_size;
    }
}

static BOOL check_pcr7_variable_event(
    const uint8_t* payload,
    uint32_t event_size,
    BOOL* out_is_secure_boot,
    BOOL* out_is_enabled,
    BOOL* out_is_audit_mode,
    BOOL* out_audit_enabled,
    BOOL* out_is_setup_mode,
    BOOL* out_setup_enabled,
    BOOL* out_is_pk,
    BOOL* out_is_kek,
    BOOL* out_has_ms_kek,
    BOOL* out_is_db,
    BOOL* out_has_ms_win_db,
    BOOL* out_has_2011_db,
    BOOL* out_is_shim_var,
    DB_SHA1_LIST* out_db_sha1s)
{
    if (out_is_secure_boot) *out_is_secure_boot = FALSE;
    if (out_is_enabled) *out_is_enabled = FALSE;
    if (out_is_audit_mode) *out_is_audit_mode = FALSE;
    if (out_audit_enabled) *out_audit_enabled = FALSE;
    if (out_is_setup_mode) *out_is_setup_mode = FALSE;
    if (out_setup_enabled) *out_setup_enabled = FALSE;
    if (out_is_pk) *out_is_pk = FALSE;
    if (out_is_kek) *out_is_kek = FALSE;
    if (out_has_ms_kek) *out_has_ms_kek = FALSE;
    if (out_is_db) *out_is_db = FALSE;
    if (out_has_ms_win_db) *out_has_ms_win_db = FALSE;
    if (out_has_2011_db) *out_has_2011_db = FALSE;
    if (out_is_shim_var) *out_is_shim_var = FALSE;
    if (!payload || event_size < 32) return FALSE;

    static const uint8_t efi_global_variable_guid[16] = {
        0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11,
        0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C
    };
    static const uint8_t efi_image_security_database_guid[16] = {
        0xCB, 0xB2, 0x19, 0xD7, 0x3A, 0x3D, 0x96, 0x45,
        0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F
    };

    if (is_shim_guid(payload)) {
        if (out_is_shim_var) *out_is_shim_var = TRUE;
        return TRUE;
    }

    BOOL is_global = (memcmp(payload, efi_global_variable_guid, 16) == 0);
    BOOL is_sec_db = (memcmp(payload, efi_image_security_database_guid, 16) == 0);
    if (!is_global && !is_sec_db) {
        return TRUE;
    }

    uint64_t name_len = 0, data_len = 0;
    memcpy(&name_len, payload + 16, 8);
    memcpy(&data_len, payload + 24, 8);

    if (name_len > 256) return TRUE;
    size_t name_bytes = (size_t)name_len * sizeof(WCHAR);
    if (32 + name_bytes > event_size || data_len > (uint64_t)(event_size - 32 - name_bytes) ||
        32 + name_bytes + data_len != event_size) return FALSE;

    const uint8_t* name_ptr = payload + 32;
    const uint8_t* var_data = payload + 32 + name_bytes;

    if (is_global) {
        if ((name_len == 10 || (name_len == 11 && name_ptr[20] == 0 && name_ptr[21] == 0)) &&
            match_unicode_name(name_ptr, (size_t)name_len, L"SecureBoot", 10)) {
            if (out_is_secure_boot) *out_is_secure_boot = TRUE;
            if (data_len >= 1 && out_is_enabled) *out_is_enabled = (var_data[0] == 0x01);
        }
        else if ((name_len == 9 || (name_len == 10 && name_ptr[18] == 0 && name_ptr[19] == 0)) &&
            match_unicode_name(name_ptr, (size_t)name_len, L"AuditMode", 9)) {
            if (out_is_audit_mode) *out_is_audit_mode = TRUE;
            if (data_len >= 1 && out_audit_enabled) *out_audit_enabled = (var_data[0] == 0x01);
        }
        else if ((name_len == 9 || (name_len == 10 && name_ptr[18] == 0 && name_ptr[19] == 0)) &&
            match_unicode_name(name_ptr, (size_t)name_len, L"SetupMode", 9)) {
            if (out_is_setup_mode) *out_is_setup_mode = TRUE;
            if (data_len >= 1 && out_setup_enabled) *out_setup_enabled = (var_data[0] != 0x00);
        }
        else if ((name_len == 2 || (name_len == 3 && name_ptr[4] == 0 && name_ptr[5] == 0)) &&
            match_unicode_name(name_ptr, (size_t)name_len, L"PK", 2)) {
            if (out_is_pk) *out_is_pk = (data_len >= 28);
        }
        else if ((name_len == 3 || (name_len == 4 && name_ptr[6] == 0 && name_ptr[7] == 0)) &&
            match_unicode_name(name_ptr, (size_t)name_len, L"KEK", 3)) {
            if (out_is_kek) *out_is_kek = (data_len >= 28);
            if (data_len >= 28 && out_has_ms_kek) {
                inspect_efi_signature_list_kek(var_data, data_len, out_has_ms_kek);
            }
        }
    }
    else if (is_sec_db) {
        if ((name_len == 2 || (name_len == 3 && name_ptr[4] == 0 && name_ptr[5] == 0)) &&
            match_unicode_name(name_ptr, (size_t)name_len, L"db", 2)) {
            if (out_is_db) *out_is_db = (data_len >= 28);
            if (data_len >= 28) {
                inspect_efi_signature_list_db(var_data, data_len, out_has_ms_win_db, out_has_2011_db, out_db_sha1s);
            }
        }
    }

    return TRUE;
}

static BOOL parse_pcr7_dbx(const uint8_t* payload, uint32_t event_size, BOOL* out_dbx_valid, uint32_t* out_entry_count) {
    if (out_dbx_valid) *out_dbx_valid = FALSE;
    if (out_entry_count) *out_entry_count = 0;
    if (!payload || event_size < 32) return FALSE;

    static const uint8_t efi_image_security_database_guid[16] = {
        0xCB, 0xB2, 0x19, 0xD7, 0x3A, 0x3D, 0x96, 0x45,
        0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F
    };

    if (memcmp(payload, efi_image_security_database_guid, 16) != 0) {
        return TRUE;
    }

    uint64_t name_len = 0, data_len = 0;
    memcpy(&name_len, payload + 16, 8);
    memcpy(&data_len, payload + 24, 8);

    if (name_len < 3 || name_len > 4) return TRUE;

    size_t name_bytes = (size_t)name_len * sizeof(WCHAR);
    if (32 + name_bytes > event_size || data_len > (uint64_t)(event_size - 32 - name_bytes) ||
        32 + name_bytes + data_len != event_size) return FALSE;

    const uint8_t* name_ptr = payload + 32;
    if (!((name_len == 3 || (name_len == 4 && name_ptr[6] == 0 && name_ptr[7] == 0)) &&
        match_unicode_name(name_ptr, (size_t)name_len, L"dbx", 3))) {
        return TRUE;
    }

    if (data_len < 28) return FALSE;

    const uint8_t* var_data = payload + 32 + name_bytes;
    size_t offset = 0;
    uint32_t valid_entries = 0;

    static const uint8_t efi_cert_sha256_guid[16] = {
        0x26, 0x16, 0xC4, 0xC1, 0x4C, 0x50, 0x92, 0x40,
        0xAC, 0xA9, 0x41, 0xF9, 0x36, 0x93, 0x43, 0x28
    };
    static const uint8_t efi_cert_x509_guid[16] = {
        0xA1, 0x59, 0xC0, 0xA5, 0xE4, 0x94, 0xA7, 0x4A,
        0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72
    };

    while (offset + 28 <= data_len) {
        uint32_t list_size = 0, header_size = 0, sig_size = 0;
        memcpy(&list_size, var_data + offset + 16, 4);
        memcpy(&header_size, var_data + offset + 20, 4);
        memcpy(&sig_size, var_data + offset + 24, 4);

        if (list_size < 28 || header_size > list_size - 28 || list_size > data_len - offset || sig_size == 0) {
            return FALSE;
        }

        uint32_t payload_bytes = list_size - 28 - header_size;
        if ((payload_bytes % sig_size) != 0) {
            return FALSE;
        }

        const uint8_t* sig_type = var_data + offset;
        if (memcmp(sig_type, efi_cert_sha256_guid, 16) == 0) {
            if (sig_size != 16 + 32) return FALSE;
            valid_entries += (payload_bytes / sig_size);
        }
        else if (memcmp(sig_type, efi_cert_x509_guid, 16) == 0) {
            if (sig_size <= 16) return FALSE;
            valid_entries += (payload_bytes / sig_size);
        }

        offset += list_size;
    }

    if (offset != data_len) return FALSE;

    if (valid_entries > 0) {
        if (out_dbx_valid) *out_dbx_valid = TRUE;
        if (out_entry_count) *out_entry_count = valid_entries;
    }

    return TRUE;
}

static pcr7_authority_type classify_pcr7_authority(
    const uint8_t* payload,
    uint32_t event_size,
    BOOL after_sep,
    BOOL* out_is_windows_uefi_ca_2023,
    BOOL* out_is_legacy_2011_cert,
    BOOL* out_is_2023_3p_bootloader_ca,
    BOOL* out_is_uefi_ca,
    BOOL* out_is_custom_x509_db,
    BOOL* out_is_non_x509_db,
    BOOL* out_is_dbx_event,
    BOOL* out_is_dbt_dbr_event,
    BYTE out_cert_sha1[20],
    char* out_diag,
    size_t out_diag_cap)
{
    if (out_is_windows_uefi_ca_2023) *out_is_windows_uefi_ca_2023 = FALSE;
    if (out_is_legacy_2011_cert) *out_is_legacy_2011_cert = FALSE;
    if (out_is_2023_3p_bootloader_ca) *out_is_2023_3p_bootloader_ca = FALSE;
    if (out_is_uefi_ca) *out_is_uefi_ca = FALSE;
    if (out_is_custom_x509_db) *out_is_custom_x509_db = FALSE;
    if (out_is_non_x509_db) *out_is_non_x509_db = FALSE;
    if (out_is_dbx_event) *out_is_dbx_event = FALSE;
    if (out_is_dbt_dbr_event) *out_is_dbt_dbr_event = FALSE;
    if (out_cert_sha1) memset(out_cert_sha1, 0, 20);
    if (out_diag && out_diag_cap > 0) out_diag[0] = '\0';
    if (!payload || event_size < 32) {
        if (out_diag && out_diag_cap > 0) StringCchPrintfA(out_diag, out_diag_cap, "event_size=%u (<32)", event_size);
        return AUTHORITY_UNKNOWN;
    }

    static const uint8_t efi_image_security_database_guid[16] = {
        0xCB, 0xB2, 0x19, 0xD7, 0x3A, 0x3D, 0x96, 0x45,
        0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F
    };
    static const uint8_t efi_global_variable_guid[16] = {
        0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11,
        0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C
    };

    uint64_t name_len = 0, data_len = 0;
    memcpy(&name_len, payload + 16, 8);
    memcpy(&data_len, payload + 24, 8);

    char guid_str[40] = { 0 };
    format_guid_str(payload, guid_str);
    char var_name[64] = { 0 };
    if (name_len <= 256 && 32 + (size_t)name_len * 2 <= event_size) {
        format_utf16_ascii(payload + 32, name_len, var_name, sizeof(var_name));
    }

    BOOL is_sec_db = (memcmp(payload, efi_image_security_database_guid, 16) == 0);
    BOOL is_global = (memcmp(payload, efi_global_variable_guid, 16) == 0);
    if (!is_sec_db && !is_global) {
        if (out_diag && out_diag_cap > 0) {
            StringCchPrintfA(out_diag, out_diag_cap, "GUID={%s}, Var='%s', data_len=%llu, after_sep=%d",
                guid_str, var_name, (unsigned long long)data_len, after_sep);
        }
        return AUTHORITY_UNKNOWN;
    }

    if (name_len < 2 || name_len > 4) {
        if (out_diag && out_diag_cap > 0) {
            StringCchPrintfA(out_diag, out_diag_cap, "GUID={%s}, Var='%s', name_len=%llu, data_len=%llu, after_sep=%d",
                guid_str, var_name, (unsigned long long)name_len, (unsigned long long)data_len, after_sep);
        }
        return AUTHORITY_UNKNOWN;
    }

    size_t name_bytes = (size_t)name_len * sizeof(WCHAR);
    if (32 + name_bytes > event_size || data_len > (uint64_t)(event_size - 32 - name_bytes) ||
        32 + name_bytes + data_len != event_size) {
        if (out_diag && out_diag_cap > 0) {
            StringCchPrintfA(out_diag, out_diag_cap, "Malformed UEFI var bounds: event_size=%u, name_len=%llu, data_len=%llu",
                event_size, (unsigned long long)name_len, (unsigned long long)data_len);
        }
        return AUTHORITY_UNKNOWN;
    }

    const uint8_t* name_ptr = payload + 32;
    if ((name_len == 3 || (name_len == 4 && name_ptr[6] == 0 && name_ptr[7] == 0)) &&
        match_unicode_name(name_ptr, (size_t)name_len, L"dbx", 3)) {
        if (out_is_dbx_event) *out_is_dbx_event = TRUE;
        return AUTHORITY_OPTION_ROM_OR_OEM;
    }
    if (is_sec_db && (name_len == 3 || (name_len == 4 && name_ptr[6] == 0 && name_ptr[7] == 0)) &&
        (match_unicode_name(name_ptr, (size_t)name_len, L"dbt", 3) ||
            match_unicode_name(name_ptr, (size_t)name_len, L"dbr", 3))) {
        if (out_is_dbt_dbr_event) *out_is_dbt_dbr_event = TRUE;
        if (out_diag && out_diag_cap > 0) {
            StringCchPrintfA(out_diag, out_diag_cap, "Var='%s', data_len=%llu, after_sep=%d",
                var_name, (unsigned long long)data_len, after_sep);
        }
        return AUTHORITY_OPTION_ROM_OR_OEM;
    }
    if (!((name_len == 2 || (name_len == 3 && name_ptr[4] == 0 && name_ptr[5] == 0)) &&
        match_unicode_name(name_ptr, (size_t)name_len, L"db", 2))) {
        if (out_diag && out_diag_cap > 0) {
            StringCchPrintfA(out_diag, out_diag_cap, "GUID={%s}, Var='%s', data_len=%llu, after_sep=%d",
                guid_str, var_name, (unsigned long long)data_len, after_sep);
        }
        return AUTHORITY_UNKNOWN;
    }

    if (data_len <= 16) {
        if (out_is_non_x509_db) *out_is_non_x509_db = TRUE;
        if (out_diag && out_diag_cap > 0) {
            StringCchPrintfA(out_diag, out_diag_cap, "Var='db', data_len=%llu (<=16), after_sep=%d",
                (unsigned long long)data_len, after_sep);
        }
        return AUTHORITY_OPTION_ROM_OR_OEM;
    }

    size_t cert_offset = 32 + name_bytes + 16;
    DWORD cert_size = (DWORD)(data_len - 16);

    PCCERT_CONTEXT p_cert = CertCreateCertificateContext(
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        payload + cert_offset,
        cert_size
    );

    if (!p_cert) {
        if (out_is_non_x509_db) *out_is_non_x509_db = TRUE;
        if (out_diag && out_diag_cap > 0) {
            char owner_guid[40] = { 0 };
            format_guid_str(payload + 32 + name_bytes, owner_guid);
            StringCchPrintfA(out_diag, out_diag_cap, "Var='db', Owner={%s}, payload_len=%lu, after_sep=%d",
                owner_guid, (unsigned long)cert_size, after_sep);
        }
        return AUTHORITY_OPTION_ROM_OR_OEM;
    }

    char subj[128] = { 0 };
    char iss[128] = { 0 };
    CertGetNameStringA(p_cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, subj, sizeof(subj));
    CertGetNameStringA(p_cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, NULL, iss, sizeof(iss));

    BYTE leaf_sha1[20] = { 0 };
    DWORD cb_leaf_sha1 = sizeof(leaf_sha1);
    char sha1_hex[41] = "unknown";

    if (CertGetCertificateContextProperty(p_cert, CERT_SHA1_HASH_PROP_ID, leaf_sha1, &cb_leaf_sha1) && cb_leaf_sha1 == 20) {
        if (out_cert_sha1) memcpy(out_cert_sha1, leaf_sha1, 20);
        format_sha1_hex(leaf_sha1, sha1_hex);
        if (out_diag && out_diag_cap > 0) {
            StringCchPrintfA(out_diag, out_diag_cap, "Subject='%s', Issuer='%s', SHA1=%s, after_sep=%d",
                subj, iss, sha1_hex, after_sep);
        }

        static const BYTE win_uefi_ca_2023_sha1[20] = {
            0x45, 0xA0, 0xFA, 0x32, 0x60, 0x47, 0x73, 0xC8, 0x24, 0x33,
            0xC3, 0xB7, 0xD5, 0x9E, 0x74, 0x66, 0xB3, 0xAC, 0x0C, 0x67
        };
        static const BYTE win_pca_2011_sha1[20] = {
            0x58, 0x0A, 0x6F, 0x4C, 0xC4, 0xE4, 0xB6, 0x69, 0xB9, 0xEB,
            0xDC, 0x1B, 0x2B, 0x3E, 0x08, 0x7B, 0x80, 0xD0, 0x67, 0x8D
        };
        static const BYTE uefi_ca_2011_sha1[20] = {
            0x46, 0xDE, 0xF6, 0x3B, 0x5C, 0xE6, 0x1C, 0xF8, 0xBA, 0x0D,
            0xE2, 0xE6, 0x63, 0x9C, 0x10, 0x19, 0xD0, 0xED, 0x14, 0xF3
        };
        static const BYTE uefi_ca_2023_sha1[20] = {
            0xB5, 0xEE, 0xB4, 0xA6, 0x70, 0x60, 0x48, 0x07, 0x3F, 0x0E,
            0xD2, 0x96, 0xE7, 0xF5, 0x80, 0xA7, 0x90, 0xB5, 0x9E, 0xAA
        };
        static const BYTE oprom_ca_2023_sha1[20] = {
            0x3F, 0xB3, 0x9E, 0x2B, 0x8B, 0xD1, 0x83, 0xBF, 0x9E, 0x45,
            0x94, 0xE7, 0x21, 0x83, 0xCA, 0x60, 0xAF, 0xCD, 0x42, 0x77
        };

        if (memcmp(leaf_sha1, win_uefi_ca_2023_sha1, 20) == 0) {
            if (out_is_windows_uefi_ca_2023) *out_is_windows_uefi_ca_2023 = TRUE;
            CertFreeCertificateContext(p_cert);
            return AUTHORITY_WINDOWS_PRODUCTION_PCA;
        }
        if (memcmp(leaf_sha1, win_pca_2011_sha1, 20) == 0) {
            if (out_is_legacy_2011_cert) *out_is_legacy_2011_cert = TRUE;
            CertFreeCertificateContext(p_cert);
            return AUTHORITY_WINDOWS_PRODUCTION_PCA;
        }
        if (memcmp(leaf_sha1, uefi_ca_2011_sha1, 20) == 0) {
            if (out_is_legacy_2011_cert) *out_is_legacy_2011_cert = TRUE;
            if (out_is_uefi_ca) *out_is_uefi_ca = TRUE;
            CertFreeCertificateContext(p_cert);
            return AUTHORITY_UEFI_CA;
        }
        if (memcmp(leaf_sha1, uefi_ca_2023_sha1, 20) == 0) {
            if (out_is_2023_3p_bootloader_ca) *out_is_2023_3p_bootloader_ca = TRUE;
            if (out_is_uefi_ca) *out_is_uefi_ca = TRUE;
            CertFreeCertificateContext(p_cert);
            return AUTHORITY_UEFI_CA;
        }
        if (memcmp(leaf_sha1, oprom_ca_2023_sha1, 20) == 0) {
            if (out_is_uefi_ca) *out_is_uefi_ca = TRUE;
            CertFreeCertificateContext(p_cert);
            return AUTHORITY_UEFI_CA;
        }
    }
    else if (out_diag && out_diag_cap > 0) {
        StringCchPrintfA(out_diag, out_diag_cap, "Subject='%s', Issuer='%s', SHA1=%s, after_sep=%d",
            subj, iss, sha1_hex, after_sep);
    }

    CERT_CHAIN_PARA chain_para = { sizeof(CERT_CHAIN_PARA) };
    PCCERT_CHAIN_CONTEXT p_chain = NULL;
    DWORD chain_flags = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL;
    pcr7_authority_type result = AUTHORITY_OPTION_ROM_OR_OEM;

    if (CertGetCertificateChain(NULL, p_cert, NULL, NULL, &chain_para, chain_flags, NULL, &p_chain)) {
        if (p_chain && p_chain->cChain > 0 && p_chain->rgpChain[0]->cElement > 1) {
            DWORD err = p_chain->TrustStatus.dwErrorStatus;
            DWORD critical_errors = CERT_TRUST_IS_UNTRUSTED_ROOT |
                CERT_TRUST_IS_NOT_SIGNATURE_VALID |
                CERT_TRUST_IS_CYCLIC |
                CERT_TRUST_IS_NOT_TIME_VALID;

            if ((err & critical_errors) == 0) {
                PCERT_CHAIN_ELEMENT root_elem = p_chain->rgpChain[0]->rgpElement[p_chain->rgpChain[0]->cElement - 1];
                BYTE root_sha1[20] = { 0 };
                DWORD cb_root_sha1 = sizeof(root_sha1);
                if (CertGetCertificateContextProperty(root_elem->pCertContext, CERT_SHA1_HASH_PROP_ID, root_sha1, &cb_root_sha1) && cb_root_sha1 == 20) {
                    static const BYTE ms_root_2010_sha1[20] = {
                        0x3B, 0x1E, 0xFD, 0x3A, 0x66, 0xEA, 0x28, 0xB1, 0x66, 0x97,
                        0x39, 0x47, 0x03, 0xA7, 0x2C, 0xA3, 0x40, 0xA0, 0x5B, 0xD5
                    };
                    static const BYTE ms_root_auth_sha1[20] = {
                        0xA4, 0x34, 0x89, 0x15, 0x9A, 0x52, 0x0F, 0x0D, 0x93, 0xD0,
                        0x32, 0xCC, 0xAF, 0x37, 0xE7, 0xFE, 0x20, 0xA8, 0xB4, 0x19
                    };
                    static const BYTE ms_3p_root_sha1[20] = {
                        0xF4, 0x8D, 0x18, 0x28, 0x36, 0xAC, 0x1A, 0x60, 0x08, 0x33,
                        0x80, 0x47, 0xEA, 0x9E, 0xEE, 0x4B, 0x9A, 0x8B, 0x74, 0x90
                    };
                    static const BYTE ms_rsa_devices_root_2021_sha1[20] = {
                        0xFE, 0x20, 0xE4, 0x0E, 0xC7, 0x9C, 0x64, 0x69, 0x56, 0x8B,
                        0xBA, 0x14, 0x76, 0x64, 0xD3, 0x65, 0x0B, 0x9E, 0x27, 0x6D
                    };

                    if (memcmp(root_sha1, ms_root_2010_sha1, 20) == 0 ||
                        memcmp(root_sha1, ms_root_auth_sha1, 20) == 0 ||
                        memcmp(root_sha1, ms_rsa_devices_root_2021_sha1, 20) == 0) {
                        if (str_contains_ci(subj, "UEFI CA") && !str_contains_ci(subj, "Windows UEFI CA")) {
                            result = AUTHORITY_UEFI_CA;
                        }
                        else if (str_contains_ci(subj, "Option ROM")) {
                            result = AUTHORITY_UEFI_CA;
                        }
                        else if (str_contains_ci(subj, "Windows")) {
                            result = AUTHORITY_WINDOWS_PRODUCTION_PCA;
                        }
                    }
                    else if (memcmp(root_sha1, ms_3p_root_sha1, 20) == 0) {
                        result = AUTHORITY_UEFI_CA;
                    }
                }
            }
        }
        if (p_chain) CertFreeCertificateChain(p_chain);
    }

    if (result == AUTHORITY_UEFI_CA && out_is_uefi_ca) {
        *out_is_uefi_ca = TRUE;
    }
    if (result == AUTHORITY_OPTION_ROM_OR_OEM && out_is_custom_x509_db) {
        *out_is_custom_x509_db = TRUE;
    }

    CertFreeCertificateContext(p_cert);
    return result;
}

static BOOL is_sha1_pcr_trivial_or_capped(const BYTE pcr[20], int pcr_idx) {
    BYTE zeros[20] = { 0 };
    if (memcmp(pcr, zeros, 20) == 0) return TRUE;

    if (pcr_idx == 0) {
        BOOL prefix_zero = TRUE;
        for (int i = 0; i < 19; i++) {
            if (pcr[i] != 0) { prefix_zero = FALSE; break; }
        }
        if (prefix_zero && pcr[19] <= 4) return TRUE;
    }

    static const BYTE sep_vals[3][4] = {
        { 0x00, 0x00, 0x00, 0x00 },
        { 0x01, 0x00, 0x00, 0x00 },
        { 0xFF, 0xFF, 0xFF, 0xFF }
    };
    BYTE localities[3] = { 0, 3, 4 };
    int loc_count = (pcr_idx == 0) ? 3 : 1;

    for (int l = 0; l < loc_count; l++) {
        BYTE base[20] = { 0 };
        base[19] = localities[l];
        for (int s = 0; s < 3; s++) {
            BYTE sep_hash[20];
            if (calculate_sha1(sep_vals[s], 4, sep_hash)) {
                BYTE concat[40];
                memcpy(concat, base, 20);
                memcpy(concat + 20, sep_hash, 20);
                BYTE capped[20];
                if (calculate_sha1(concat, 40, capped) && memcmp(pcr, capped, 20) == 0) {
                    return TRUE;
                }
            }
        }
    }
    return FALSE;
}

static void print_hex_bytes(const char* prefix, const BYTE* buf, int len) {
    printf("%s", prefix);
    for (int i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

typedef struct {
    BOOL sawTrustBoundary;
    BOOL sawBootCounter;
    uint64_t bootCounter;
    BOOL sawTransferControl;
    uint32_t transferControl;
    BOOL nosigcheck;
    BOOL bootDebugging;
    BOOL osKernelDebug;
    BOOL sawCodeIntegrity;
    BOOL codeIntegrityDisabled;
    BOOL testSigning;
    BOOL safeMode;
    BOOL winPe;
    BOOL hypervisorDebug;
    BOOL flightSigning;
    BOOL imageUnvalidated;
} SIPA_ATTEST_STATE;

typedef struct {
    BOOL isUefi;
    BOOL hasPPFlags;
    UINT32 ppFlags;
    BOOL hasSetPcrBanks;
    BOOL hasTcg2ConfigInfo;
} UEFI_LIVE_CAPS;

static BOOL enable_system_environment_privilege(void) {
    HANDLE h_token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &h_token)) {
        return FALSE;
    }
    TOKEN_PRIVILEGES tp = { 0 };
    if (!LookupPrivilegeValueW(NULL, SE_SYSTEM_ENVIRONMENT_NAME, &tp.Privileges[0].Luid)) {
        CloseHandle(h_token);
        return FALSE;
    }
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = AdjustTokenPrivileges(h_token, FALSE, &tp, sizeof(tp), NULL, NULL);
    DWORD err = GetLastError();
    CloseHandle(h_token);
    return (ok && err == ERROR_SUCCESS);
}

static BOOL is_uefi_boot_environment(void) {
    typedef BOOL(WINAPI* PFN_GET_FIRMWARE_TYPE)(PFIRMWARE_TYPE);
    HMODULE h_k32 = GetModuleHandleW(L"kernel32.dll");
    if (h_k32) {
        PFN_GET_FIRMWARE_TYPE p_gft = (PFN_GET_FIRMWARE_TYPE)GetProcAddress(h_k32, "GetFirmwareType");
        if (p_gft) {
            FIRMWARE_TYPE fw_type = FirmwareTypeUnknown;
            if (p_gft(&fw_type)) {
                return (fw_type == FirmwareTypeUefi);
            }
        }
    }
    GetFirmwareEnvironmentVariableW(L"", L"{00000000-0000-0000-0000-000000000000}", NULL, 0);
    return (GetLastError() != ERROR_INVALID_FUNCTION);
}

static BOOL read_uefi_variable_alloc(const WCHAR* name, const WCHAR* guid, BYTE** out_buf, DWORD* out_size) {
    if (!name || !guid || !out_buf || !out_size) return FALSE;
    *out_buf = NULL;
    *out_size = 0;

    DWORD cap = 4096;
    for (int attempt = 0; attempt < 5; attempt++) {
        BYTE* buf = (BYTE*)malloc(cap);
        if (!buf) return FALSE;
        SetLastError(ERROR_SUCCESS);
        DWORD got = GetFirmwareEnvironmentVariableW(name, guid, buf, cap);
        DWORD err = GetLastError();
        if (got > 0) {
            *out_buf = buf;
            *out_size = got;
            return TRUE;
        }
        free(buf);
        if (err == ERROR_INSUFFICIENT_BUFFER && cap < 65536) {
            cap *= 2;
            continue;
        }
        break;
    }
    return FALSE;
}

static BOOL extract_uefi_var_from_event(
    const uint8_t* payload,
    uint32_t event_size,
    uint8_t out_guid[16],
    const uint8_t** out_name,
    uint64_t* out_name_len,
    const uint8_t** out_data,
    uint64_t* out_data_len)
{
    if (!payload || event_size < 32 || !out_guid || !out_name || !out_name_len || !out_data || !out_data_len) return FALSE;
    uint64_t name_len = 0, data_len = 0;
    memcpy(&name_len, payload + 16, 8);
    memcpy(&data_len, payload + 24, 8);
    if (name_len > 256) return FALSE;
    size_t name_bytes = (size_t)name_len * sizeof(WCHAR);
    if (32 + name_bytes > event_size || data_len > (uint64_t)(event_size - 32 - name_bytes)) return FALSE;
    if (32 + name_bytes + data_len != event_size) return FALSE;

    memcpy(out_guid, payload, 16);
    *out_name = payload + 32;
    *out_name_len = name_len;
    *out_data = payload + 32 + name_bytes;
    *out_data_len = data_len;
    return TRUE;
}

static BOOL inspect_sipa_payload(const uint8_t* data, uint32_t size, SIPA_ATTEST_STATE* st, int depth) {
    if (!data || !st || depth > 8) return FALSE;
    uint32_t pos = 0;
    while (pos + 8 <= size) {
        uint32_t sipa_type = 0, sipa_len = 0;
        memcpy(&sipa_type, data + pos, 4);
        memcpy(&sipa_len, data + pos + 4, 4);
        pos += 8;
        if (sipa_len > size - pos) return FALSE;
        const uint8_t* val = data + pos;

        if ((sipa_type & SIPAEVENTTYPE_CONTAINER_MASK) == SIPAEVENTTYPE_CONTAINER_VAL) {
            if (sipa_type == SIPAEVENT_TRUSTBOUNDARY) st->sawTrustBoundary = TRUE;
            if (!inspect_sipa_payload(val, sipa_len, st, depth + 1)) return FALSE;
        }
        else {
            switch (sipa_type) {
            case SIPAEVENT_BOOTCOUNTER:
                if (sipa_len == 8) {
                    st->sawBootCounter = TRUE;
                    memcpy(&st->bootCounter, val, 8);
                }
                break;
            case SIPAEVENT_TRANSFER_CONTROL:
                if (sipa_len == 4) {
                    st->sawTransferControl = TRUE;
                    memcpy(&st->transferControl, val, 4);
                    if (st->transferControl == 4) st->nosigcheck = TRUE;
                }
                break;
            case SIPAEVENT_BOOTDEBUGGING:
                if (sipa_len >= 1 && val[0] != 0) st->bootDebugging = TRUE;
                break;
            case SIPAEVENT_OSKERNELDEBUG:
                if (sipa_len >= 1 && val[0] != 0) st->osKernelDebug = TRUE;
                break;
            case SIPAEVENT_CODEINTEGRITY:
                if (sipa_len >= 1) {
                    st->sawCodeIntegrity = TRUE;
                    if (val[0] == 0) st->codeIntegrityDisabled = TRUE;
                }
                break;
            case SIPAEVENT_TESTSIGNING:
                if (sipa_len >= 1 && val[0] != 0) st->testSigning = TRUE;
                break;
            case SIPAEVENT_SAFEMODE:
                if (sipa_len >= 1 && val[0] != 0) st->safeMode = TRUE;
                break;
            case SIPAEVENT_WINPE:
                if (sipa_len >= 1 && val[0] != 0) st->winPe = TRUE;
                break;
            case SIPAEVENT_HYPERVISOR_DEBUG:
                if (sipa_len >= 1 && val[0] != 0) st->hypervisorDebug = TRUE;
                break;
            case SIPAEVENT_FLIGHTSIGNING:
                if (sipa_len >= 1 && val[0] != 0) st->flightSigning = TRUE;
                break;
            case SIPAEVENT_IMAGEVALIDATED:
                if (sipa_len >= 1 && val[0] == 0) st->imageUnvalidated = TRUE;
                break;
            default:
                break;
            }
        }
        pos += sipa_len;
    }
    return (pos == size);
}

static BOOL is_sha256_all_zero(const BYTE digest[32]) {
    for (int i = 0; i < 32; i++) {
        if (digest[i] != 0) return FALSE;
    }
    return TRUE;
}

static BOOL check_live_uefi_firmware_and_variables(
    const BYTE* pcr7_pk_blob,
    DWORD pcr7_pk_size,
    UEFI_LIVE_CAPS* out_caps)
{
    if (out_caps) memset(out_caps, 0, sizeof(*out_caps));

    if (!is_uefi_boot_environment()) {
        printf("[-] Attestation rejected: System is not booted in UEFI mode (Legacy BIOS cannot provide Secure Boot attestation).\n");
        return FALSE;
    }
    if (out_caps) out_caps->isUefi = TRUE;

    HKEY h_sb_key = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", 0, KEY_READ, &h_sb_key) == ERROR_SUCCESS) {
        DWORD sb_val = 0, dw_type = 0, cb_val = sizeof(sb_val);
        if (RegQueryValueExW(h_sb_key, L"UEFISecureBootEnabled", NULL, &dw_type, (LPBYTE)&sb_val, &cb_val) == ERROR_SUCCESS &&
            dw_type == REG_DWORD && sb_val != 1) {
            RegCloseKey(h_sb_key);
            printf("[-] Attestation rejected: Windows SecureBoot state reports UEFISecureBootEnabled=%u.\n", sb_val);
            return FALSE;
        }
        RegCloseKey(h_sb_key);
    }

    BOOL has_env_priv = enable_system_environment_privilege();

    static const WCHAR* kGlobalGuid = L"{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";
    static const WCHAR* kShimGuid = L"{605DAB50-E046-4300-ABB6-3DD810DD8B23}";
    static const WCHAR* kShimLockGuid = L"{605DAC50-3784-4652-B2A7-717E91D3DA77}";
    static const WCHAR* kPpiGuid = L"{AEB9C5C1-94F1-4D02-BFD9-4602DB2D3C54}";
    static const WCHAR* kTcg2CfgGuid = L"{07A66697-D400-4903-B3DA-67A61D2B7058}";
    static const WCHAR* kSetPcrGuid = L"{8376BDCA-5E03-4735-951A-4A74141E5886}";

    BYTE* data = NULL;
    DWORD len = 0;

    if (read_uefi_variable_alloc(L"SecureBoot", kGlobalGuid, &data, &len)) {
        BOOL sb_ok = (len >= 1 && data[0] == 0x01);
        free(data);
        if (!sb_ok) {
            printf("[-] Attestation rejected: Live UEFI SecureBoot variable is disabled.\n");
            return FALSE;
        }
    }
    else if (has_env_priv) {
        printf("[-] Attestation rejected: Unable to read live UEFI SecureBoot variable.\n");
        return FALSE;
    }

    if (read_uefi_variable_alloc(L"SetupMode", kGlobalGuid, &data, &len)) {
        BOOL sm_ok = (len >= 1 && data[0] == 0x00);
        free(data);
        if (!sm_ok) {
            printf("[-] Attestation rejected: Live UEFI SetupMode is active.\n");
            return FALSE;
        }
    }
    else if (has_env_priv) {
        printf("[-] Attestation rejected: Unable to read live UEFI SetupMode variable.\n");
        return FALSE;
    }

    if (read_uefi_variable_alloc(L"AuditMode", kGlobalGuid, &data, &len)) {
        BOOL am_bad = (len >= 1 && data[0] == 0x01);
        free(data);
        if (am_bad) {
            printf("[-] Attestation rejected: Live UEFI AuditMode is active.\n");
            return FALSE;
        }
    }

    if (pcr7_pk_blob && pcr7_pk_size >= 28) {
        if (read_uefi_variable_alloc(L"PK", kGlobalGuid, &data, &len)) {
            BOOL pk_match = (len == pcr7_pk_size && memcmp(data, pcr7_pk_blob, len) == 0);
            free(data);
            if (!pk_match) {
                printf("[-] Attestation rejected: Live UEFI PK variable disagrees with PCR 7 TCG Event Log.\n");
                return FALSE;
            }
        }
        else if (has_env_priv) {
            printf("[-] Attestation rejected: Unable to read live UEFI PK variable.\n");
            return FALSE;
        }
    }

    const WCHAR* shim_rt_names[5] = { L"MokListRT", L"MokListXRT", L"SbatLevelRT", L"MokSBStateRT", L"MokListTrustedRT" };
    for (int i = 0; i < 5; i++) {
        if (read_uefi_variable_alloc(shim_rt_names[i], kShimGuid, &data, &len)) {
            free(data);
            printf("[-] Attestation rejected: Linux shim/MOK runtime variable (%S) present in UEFI NVRAM.\n", shim_rt_names[i]);
            return FALSE;
        }
        if (read_uefi_variable_alloc(shim_rt_names[i], kShimLockGuid, &data, &len)) {
            free(data);
            printf("[-] Attestation rejected: Linux shim/MOK runtime variable (%S) present in UEFI NVRAM.\n", shim_rt_names[i]);
            return FALSE;
        }
    }

    if (out_caps) {
        if (read_uefi_variable_alloc(L"Tcg2PhysicalPresenceFlags", kPpiGuid, &data, &len)) {
            if (len == 4) {
                memcpy(&out_caps->ppFlags, data, 4);
                out_caps->hasPPFlags = TRUE;
            }
            else if (len == 2) {
                UINT16 f16 = 0;
                memcpy(&f16, data, 2);
                out_caps->ppFlags = f16;
                out_caps->hasPPFlags = TRUE;
            }
            free(data);
        }
        if (read_uefi_variable_alloc(L"SetPcrBanks", kSetPcrGuid, &data, &len)) {
            out_caps->hasSetPcrBanks = TRUE;
            free(data);
        }
        if (read_uefi_variable_alloc(L"Tcg2ConfigInfo", kTcg2CfgGuid, &data, &len)) {
            out_caps->hasTcg2ConfigInfo = TRUE;
            free(data);
        }
    }

    return TRUE;
}

static BOOL check_live_code_integrity(void) {
    typedef struct {
        ULONG Length;
        ULONG CodeIntegrityOptions;
    } SYS_CI_INFO;
    typedef NTSTATUS(NTAPI* PFN_NT_QSI)(ULONG, PVOID, ULONG, PULONG);

    HMODULE h_ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!h_ntdll) return TRUE;
    PFN_NT_QSI p_ntqsi = (PFN_NT_QSI)GetProcAddress(h_ntdll, "NtQuerySystemInformation");
    if (!p_ntqsi) return TRUE;

    SYS_CI_INFO ci = { sizeof(ci), 0 };
    ULONG ret_len = 0;
    if (p_ntqsi(0x67, &ci, sizeof(ci), &ret_len) != STATUS_SUCCESS) return TRUE;

    if ((ci.CodeIntegrityOptions & 0x00000001U) == 0) {
        printf("[-] Attestation rejected: OS Code Integrity is disabled.\n");
        return FALSE;
    }
    if ((ci.CodeIntegrityOptions & 0x00000002U) != 0) {
        printf("[-] Attestation rejected: OS Test Signing mode is active.\n");
        return FALSE;
    }
    if ((ci.CodeIntegrityOptions & 0x00000080U) != 0) {
        printf("[-] Attestation rejected: OS Kernel Debug mode is active.\n");
        return FALSE;
    }
    return TRUE;
}

static BOOL check_tbs_device_info(void) {
    TPM_DEVICE_INFO dev_info = { 0 };
    if (Tbsi_GetDeviceInfo(sizeof(dev_info), &dev_info) != TBS_SUCCESS) {
        return TRUE;
    }
    if (dev_info.tpmVersion != TPM_VERSION_20) {
        printf("[-] Attestation rejected: TBS device is not TPM 2.0 (version=%u).\n", dev_info.tpmVersion);
        return FALSE;
    }
    if (dev_info.tpmInterfaceType == TPM_IFTYPE_EMULATOR) {
        printf("[-] Attestation rejected: TBS reports TPM_IFTYPE_EMULATOR.\n");
        return FALSE;
    }
    return TRUE;
}

BOOL detect_tpm_passthrough(PCCERT_CONTEXT ek_cert) {
    if (!ek_cert) return FALSE;

    BOOL attested = FALSE;
    TBS_HCONTEXT h_tbs_context = 0;
    BYTE* log_buffer = NULL;
    BYTE* pcr7_pk_blob = NULL;
    DWORD pcr7_pk_size = 0;
    DB_SHA1_LIST pcr7_db_sha1s = { 0 };

    if (!check_tbs_device_info()) {
        goto cleanup;
    }

    uint32_t pcr7_windows_auth_count = 0;
    uint32_t pcr7_pre_windows_non_ms_authority_count = 0;
    pcr7_authority_type pcr7_last_authority = AUTHORITY_UNKNOWN;
    BOOL pcr7_last_is_ca_2023 = FALSE;
    BOOL pcr7_any_2011_cert = FALSE;
    BOOL pcr7_uefi_ca_2023_bootloader_seen = FALSE;
    BOOL pcr7_uefi_ca_seen = FALSE;
    BOOL pcr7_custom_x509_db_authority_seen = FALSE;
    BOOL pcr7_non_x509_db_seen = FALSE;
    BOOL pcr7_non_x509_db_after_sep = FALSE;
    BOOL pcr7_unknown_authority_seen = FALSE;
    BOOL pcr7_uefi_ca_after_sep_pending = FALSE;
    BOOL pcr7_uefi_ca_verified_pcr4_app = FALSE;

    char diag_custom_x509[256] = { 0 };
    char diag_non_x509_after_sep[256] = { 0 };
    char diag_non_x509[256] = { 0 };
    char diag_unknown_auth[256] = { 0 };
    char diag_uefi_ca_pcr4[256] = { 0 };

    BYTE pcr7_last_win_cert_sha1[20] = { 0 };
    BOOL pcr7_has_last_win_cert_sha1 = FALSE;

    BOOL pcr7_shim_seen = FALSE;
    BOOL pcr7_separator_seen = FALSE;
    uint32_t pcr7_separator_count = 0;
    BOOL pcr7_invalid_sequence = FALSE;
    BOOL pcr7_authority_after_windows = FALSE;
    BOOL pcr7_secure_boot_enabled = FALSE;
    BOOL pcr7_secure_boot_disabled_seen = FALSE;
    BOOL pcr7_secure_boot_conflict = FALSE;
    BOOL pcr7_audit_mode_enabled = FALSE;
    BOOL pcr7_setup_mode_enabled = FALSE;
    BOOL pcr7_pk_valid = FALSE;
    BOOL pcr7_pk_clean = FALSE;
    BOOL pcr7_pk_test_warning = FALSE;
    BOOL pcr7_kek_valid = FALSE;
    BOOL pcr7_kek_has_ms = FALSE;
    BOOL pcr7_db_valid = FALSE;
    BOOL pcr7_db_has_ms_win = FALSE;
    BOOL pcr7_dbx_valid = FALSE;
    uint32_t pcr7_dbx_entries = 0;

    BOOL startup_locality_seen = FALSE;
    BOOL pcr0_extended_seen = FALSE;
    uint8_t startup_locality = 0;

    BOOL spec_has_sha1 = FALSE;
    BOOL spec_has_sha256 = FALSE;
    BOOL missing_sha1_digest_in_log = FALSE;

    UINT32 log_size = 0;
    size_t offset = 0;

    uint8_t reconstructed_sha256[24][32] = { 0 };
    uint8_t reconstructed_sha256_loc0[24][32] = { 0 };
    uint8_t reconstructed_sha1[24][20] = { 0 };

    uint8_t pcr4_after_sep_sha1[20] = { 0 };
    BOOL pcr4_after_sep_sha1_valid = FALSE;
    BOOL pcr4_bsa_seen = FALSE;
    BOOL pcr4_separator_seen = FALSE;
    uint32_t pcr4_separator_count = 0;
    uint32_t pcr4_bsa_count = 0;
    uint32_t pcr4_post_sep_bsa_count = 0;
    uint8_t pcr4_bsa_digests[16][32] = { 0 };
    uint32_t pcr4_distinct_bsa_count = 0;
    BOOL pcr4_returning_from_app_seen = FALSE;
    BOOL pcr4_pre_sep_external_app_seen = FALSE;
    BOOL pcr4_net_boot_seen = FALSE;

    uint8_t pcr7_post_sep_sha1[64][20] = { 0 };
    uint32_t pcr7_post_sep_sha1_count = 0;

    uint32_t pcr_sha256_event_counts[24] = { 0 };
    uint32_t pcr_sha1_event_counts[24] = { 0 };
    SIPA_ATTEST_STATE sipa_state = { 0 };

    AlgSizeMap alg_to_size = { 0 };
    alg_to_size.count = 0;

    TBS_CONTEXT_PARAMS2 params = { 0 };
    params.version = TBS_CONTEXT_VERSION_TWO;
    params.includeTpm20 = 1;

    if (Tbsi_Context_Create((PCTBS_CONTEXT_PARAMS)&params, &h_tbs_context) != TBS_SUCCESS) {
        printf("[-] Failed to establish TBS context.\n");
        goto cleanup;
    }

    TBS_RESULT hr = Tbsi_Get_TCG_Log_Ex(TBS_TCGLOG_SRTM_CURRENT, NULL, &log_size);
    if ((hr != TBS_E_INSUFFICIENT_BUFFER && hr != TBS_SUCCESS) || log_size == 0 || log_size > 16 * 1024 * 1024) {
        goto cleanup;
    }

    log_buffer = (BYTE*)malloc(log_size);
    if (!log_buffer) {
        goto cleanup;
    }

    hr = Tbsi_Get_TCG_Log_Ex(TBS_TCGLOG_SRTM_CURRENT, log_buffer, &log_size);
    if (hr != TBS_SUCCESS || log_size == 0) {
        goto cleanup;
    }

    alg_to_size.pairs[0].algId = TPM_ALG_SHA1; alg_to_size.pairs[0].digestSize = 20;
    alg_to_size.pairs[1].algId = TPM_ALG_SHA256; alg_to_size.pairs[1].digestSize = 32;
    alg_to_size.pairs[2].algId = TPM_ALG_SHA384; alg_to_size.pairs[2].digestSize = 48;
    alg_to_size.pairs[3].algId = TPM_ALG_SHA512; alg_to_size.pairs[3].digestSize = 64;
    alg_to_size.pairs[4].algId = TPM_ALG_SM3_256; alg_to_size.pairs[4].digestSize = 32;
    alg_to_size.count = 5;

    if (log_size >= sizeof(TCG_PCR_EVENT_HEADER)) {
        TCG_PCR_EVENT_HEADER first_header;
        memcpy(&first_header, log_buffer, sizeof(TCG_PCR_EVENT_HEADER));
        offset += sizeof(TCG_PCR_EVENT_HEADER);

        if (first_header.EventSize <= log_size - offset) {
            const uint8_t* first_event_data = log_buffer + offset;
            offset += first_header.EventSize;

            BYTE zero_sha1[20] = { 0 };
            if (first_header.PCRIndex == 0 &&
                match_et(first_header.EventType, TCG_ET_NO_ACTION) &&
                memcmp(first_header.Digest, zero_sha1, 20) == 0 &&
                first_header.EventSize >= 29 &&
                memcmp(first_event_data, "Spec ID Event03\0", 16) == 0) {
                uint8_t spec_major = first_event_data[21];
                uint8_t uintn_size = first_event_data[23];
                uint32_t num_algs = 0;
                memcpy(&num_algs, first_event_data + 24, sizeof(num_algs));
                if (spec_major != 2 || (uintn_size != 1 && uintn_size != 2) ||
                    num_algs == 0 || num_algs > 16 ||
                    28 + num_algs * 4 + 1 > first_header.EventSize) {
                    printf("[-] Attestation rejected: Invalid TCG2 Spec ID Event03 header.\n");
                    goto cleanup;
                }
                uint8_t vendor_info_sz = first_event_data[28 + num_algs * 4];
                if (28 + num_algs * 4 + 1 + vendor_info_sz > first_header.EventSize) {
                    printf("[-] Attestation rejected: Truncated TCG2 Spec ID Event03 vendor info.\n");
                    goto cleanup;
                }
                uint32_t alg_offset = 28;
                for (uint32_t j = 0; j < num_algs; ++j) {
                    uint16_t alg_id = 0, digest_size = 0;
                    memcpy(&alg_id, first_event_data + alg_offset, sizeof(alg_id));
                    memcpy(&digest_size, first_event_data + alg_offset + 2, sizeof(digest_size));
                    if (alg_id == TPM_ALG_SHA1 && digest_size == 20) spec_has_sha1 = TRUE;
                    if (alg_id == TPM_ALG_SHA256 && digest_size == 32) spec_has_sha256 = TRUE;
                    if (digest_size > 0 && digest_size <= 64) {
                        BOOL exists = FALSE;
                        for (uint32_t a = 0; a < alg_to_size.count; ++a) {
                            if (alg_to_size.pairs[a].algId == alg_id) { exists = TRUE; break; }
                        }
                        if (!exists && alg_to_size.count < MAX_ALG_PAIRS) {
                            alg_to_size.pairs[alg_to_size.count].algId = alg_id;
                            alg_to_size.pairs[alg_to_size.count].digestSize = digest_size;
                            alg_to_size.count++;
                        }
                    }
                    alg_offset += 4;
                }
            }
        }
    }

    if (!spec_has_sha256) {
        printf("[-] Attestation rejected: TCG2 Spec ID Event03 missing active SHA-256 bank.\n");
        goto cleanup;
    }

    BOOL log_format_valid = TRUE;
    while (offset < log_size) {
        if (log_size - offset < 8) {
            printf("[!] TCG Log parse error: truncated event header.\n");
            log_format_valid = FALSE;
            break;
        }
        uint32_t pcr_index = 0, event_type = 0;
        memcpy(&pcr_index, log_buffer + offset, 4);
        memcpy(&event_type, log_buffer + offset + 4, 4);
        offset += 8;

        if (log_size - offset < 4) {
            printf("[!] TCG Log parse error: truncated digest_count.\n");
            log_format_valid = FALSE;
            break;
        }
        uint32_t digest_count = 0;
        memcpy(&digest_count, log_buffer + offset, 4);
        offset += 4;

        if (digest_count > 16) {
            printf("[!] TCG Log parse error: invalid digest_count (%u).\n", digest_count);
            log_format_valid = FALSE;
            break;
        }

        uint8_t current_sha256_digest[32] = { 0 };
        uint8_t current_sha1_digest[20] = { 0 };
        BOOL has_sha256_digest = FALSE;
        BOOL has_sha1_digest = FALSE;

        for (uint32_t j = 0; j < digest_count; ++j) {
            if (log_size - offset < 2) {
                printf("[!] TCG Log parse error: truncated algId.\n");
                log_format_valid = FALSE;
                break;
            }
            uint16_t alg_id = 0;
            memcpy(&alg_id, log_buffer + offset, 2);
            offset += 2;

            uint16_t size = 0;
            for (uint32_t a = 0; a < alg_to_size.count; ++a) {
                if (alg_to_size.pairs[a].algId == alg_id) {
                    size = alg_to_size.pairs[a].digestSize;
                    break;
                }
            }
            if (size == 0 || size > log_size - offset) {
                printf("[!] TCG Log parse error: unknown algId (0x%04X) or invalid digest size.\n", alg_id);
                log_format_valid = FALSE;
                break;
            }

            if (alg_id == TPM_ALG_SHA256 && size == 32) {
                memcpy(current_sha256_digest, log_buffer + offset, 32);
                has_sha256_digest = TRUE;
            }
            else if (alg_id == TPM_ALG_SHA1 && size == 20) {
                memcpy(current_sha1_digest, log_buffer + offset, 20);
                has_sha1_digest = TRUE;
            }
            offset += size;
        }

        if (!log_format_valid) break;

        if (log_size - offset < 4) {
            printf("[!] TCG Log parse error: truncated event_size.\n");
            log_format_valid = FALSE;
            break;
        }
        uint32_t event_size = 0;
        memcpy(&event_size, log_buffer + offset, 4);
        offset += 4;

        if (event_size > log_size - offset) {
            printf("[!] TCG Log parse error: event_size (%u) exceeds buffer.\n", event_size);
            log_format_valid = FALSE;
            break;
        }
        const uint8_t* payload = log_buffer + offset;
        offset += event_size;

        if (match_et(event_type, TCG_ET_NO_ACTION)) {
            if (pcr_index == 0 && event_size >= 17 && memcmp(payload, "StartupLocality\0", 16) == 0) {
                uint8_t loc = payload[16];
                if (startup_locality_seen || pcr0_extended_seen || loc > 4) {
                    printf("[!] TCG Log error: invalid or misplaced StartupLocality (%u).\n", loc);
                    log_format_valid = FALSE;
                    break;
                }
                startup_locality_seen = TRUE;
                startup_locality = loc;
                reconstructed_sha256[0][31] = loc;
                reconstructed_sha1[0][19] = loc;
            }
            continue;
        }

        if (pcr_index >= 24) continue;

        if (!has_sha256_digest) {
            printf("[!] TCG Log parse error: event (PCR %u, type 0x%08X) lacks SHA-256 digest.\n", pcr_index, event_type);
            log_format_valid = FALSE;
            break;
        }

        if (spec_has_sha1 && !has_sha1_digest && (pcr_index <= 7 || (pcr_index >= 11 && pcr_index <= 14))) {
            missing_sha1_digest_in_log = TRUE;
        }

        if (pcr_index == 0) pcr0_extended_seen = TRUE;

        if (pcr_index == 2 && (match_et(event_type, EV_EFI_BOOT_SERVICES_DRIVER) ||
            match_et(event_type, EV_EFI_RUNTIME_SERVICES_DRIVER))) {
            pcr7_uefi_ca_after_sep_pending = FALSE;
        }

        if (pcr_index <= 7 && match_et(event_type, EV_EFI_ACTION)) {
            uint8_t act_digest[32];
            if (!calculate_sha256(payload, event_size, act_digest) ||
                memcmp(act_digest, current_sha256_digest, 32) != 0) {
                printf("[!] TCG Log error: PCR %u EV_EFI_ACTION SHA-256 digest mismatch.\n", pcr_index);
                pcr7_invalid_sequence = TRUE;
            }
            if (event_size >= 15 && memcmp(payload, "UEFI Debug Mode", 15) == 0) {
                printf("[!] TCG Log error: UEFI Debug Mode recorded in PCR %u.\n", pcr_index);
                pcr7_invalid_sequence = TRUE;
            }
            if (pcr_index == 4 && event_size >= 47 &&
                memcmp(payload, "Returning from EFI Application from Boot Option", 47) == 0) {
                pcr4_returning_from_app_seen = TRUE;
            }
        }

        if (pcr_index <= 7 && match_et(event_type, TCG_ET_SEPARATOR)) {
            uint8_t sep_digest[32];
            if (event_size != 4 || !calculate_sha256(payload, event_size, sep_digest) ||
                memcmp(sep_digest, current_sha256_digest, 32) != 0) {
                printf("[!] TCG Log error: PCR %u EV_SEPARATOR digest or size mismatch.\n", pcr_index);
                pcr7_invalid_sequence = TRUE;
            }
            else {
                uint32_t sep_val = 0;
                memcpy(&sep_val, payload, 4);
                if (sep_val == 0xFFFFFFFFU) {
                    printf("[!] TCG Log error: PCR %u recorded error separator (0xFFFFFFFF).\n", pcr_index);
                    pcr7_invalid_sequence = TRUE;
                }
            }
            if (pcr_index == 4) {
                pcr4_separator_seen = TRUE;
                pcr4_separator_count++;
            }
        }
        else if (pcr_index <= 7 && (match_et(event_type, TCG_ET_EFI_VARIABLE_BOOT) ||
            (pcr_index == 5 && match_et(event_type, EV_EFI_GPT_EVENT) && event_size >= 92))) {
            uint8_t ev_digest[32];
            if (!calculate_sha256(payload, event_size, ev_digest) ||
                memcmp(ev_digest, current_sha256_digest, 32) != 0) {
                printf("[!] TCG Log error: PCR %u event (type 0x%08X) SHA-256 digest mismatch.\n", pcr_index, event_type);
                pcr7_invalid_sequence = TRUE;
            }
            if (pcr_index == 5 && match_et(event_type, EV_EFI_GPT_EVENT) && event_size >= 92) {
                if (memcmp(payload, "EFI PART", 8) != 0) {
                    printf("[!] TCG Log error: PCR 5 EV_EFI_GPT_EVENT lacks EFI PART header.\n");
                    pcr7_invalid_sequence = TRUE;
                }
            }
        }

        if (pcr_index >= 12 && pcr_index <= 14 && match_et(event_type, EV_EVENT_TAG)) {
            uint8_t sipa_digest[32];
            if (!calculate_sha256(payload, event_size, sipa_digest) ||
                memcmp(sipa_digest, current_sha256_digest, 32) != 0) {
                printf("[!] TCG Log error: PCR %u SIPA EV_EVENT_TAG SHA-256 digest mismatch.\n", pcr_index);
                log_format_valid = FALSE;
                break;
            }
            if (!inspect_sipa_payload(payload, event_size, &sipa_state, 0)) {
                printf("[!] TCG Log error: PCR %u malformed SIPA TLV structure.\n", pcr_index);
                log_format_valid = FALSE;
                break;
            }
        }

        if (pcr_index == 7) {
            BOOL digest_matches = FALSE;
            if (match_et(event_type, TCG_ET_EFI_VARIABLE_DRIVER_CONFIG) ||
                match_et(event_type, TCG_ET_SEPARATOR) ||
                (match_et(event_type, EV_EFI_ACTION) && !pcr7_separator_seen)) {
                uint8_t computed_payload_digest[32];
                if (calculate_sha256(payload, event_size, computed_payload_digest) &&
                    memcmp(computed_payload_digest, current_sha256_digest, 32) == 0) {
                    digest_matches = TRUE;
                }
            }
            else if (match_et(event_type, TCG_ET_EFI_VARIABLE_AUTHORITY)) {
                if (event_size >= 32) {
                    uint64_t name_len = 0, data_len = 0;
                    memcpy(&name_len, payload + 16, 8);
                    memcpy(&data_len, payload + 24, 8);
                    if (name_len <= 256) {
                        size_t name_bytes = (size_t)name_len * sizeof(WCHAR);
                        if (32 + name_bytes <= event_size && data_len <= (uint64_t)(event_size - 32 - name_bytes) &&
                            32 + name_bytes + data_len == event_size) {
                            const uint8_t* var_data_ptr = payload + 32 + name_bytes;
                            uint8_t computed_auth_digest[32];
                            if (calculate_sha256(var_data_ptr, (uint32_t)data_len, computed_auth_digest) &&
                                memcmp(computed_auth_digest, current_sha256_digest, 32) == 0) {
                                digest_matches = TRUE;
                            }
                        }
                    }
                }
                if (!digest_matches) {
                    uint8_t computed_fallback[32];
                    if (calculate_sha256(payload, event_size, computed_fallback) &&
                        memcmp(computed_fallback, current_sha256_digest, 32) == 0) {
                        digest_matches = TRUE;
                    }
                }
            }
            else {
                printf("[!] PCR 7 error: unexpected event type 0x%08X in PCR 7.\n", event_type);
                pcr7_invalid_sequence = TRUE;
            }

            if (!digest_matches) {
                printf("[!] PCR 7 error: event (type 0x%08X, size %u) SHA-256 digest mismatch.\n", event_type, event_size);
                pcr7_invalid_sequence = TRUE;
            }

            if (match_et(event_type, TCG_ET_SEPARATOR)) {
                pcr7_separator_count++;
                pcr7_separator_seen = TRUE;
                if (pcr7_separator_count > 2) {
                    printf("[!] PCR 7 error: excessive separators (%u).\n", pcr7_separator_count);
                    pcr7_invalid_sequence = TRUE;
                }
            }
            else if (match_et(event_type, TCG_ET_EFI_VARIABLE_DRIVER_CONFIG)) {
                if (pcr7_separator_seen) {
                    printf("[!] PCR 7 error: EFI_VARIABLE_DRIVER_CONFIG logged after EV_SEPARATOR.\n");
                    pcr7_invalid_sequence = TRUE;
                }
                BOOL is_sb = FALSE, is_enabled = FALSE, is_audit = FALSE, audit_on = FALSE;
                BOOL is_setup = FALSE, setup_on = FALSE;
                BOOL is_pk = FALSE, is_kek = FALSE, has_ms_kek = FALSE;
                BOOL is_db = FALSE, has_ms_db = FALSE, has_2011 = FALSE, is_shim_var = FALSE;

                if (!check_pcr7_variable_event(payload, event_size,
                    &is_sb, &is_enabled, &is_audit, &audit_on,
                    &is_setup, &setup_on,
                    &is_pk, &is_kek, &has_ms_kek,
                    &is_db, &has_ms_db, &has_2011, &is_shim_var, &pcr7_db_sha1s)) {
                    printf("[!] PCR 7 error: malformed EFI_VARIABLE_DRIVER_CONFIG event (size %u).\n", event_size);
                    pcr7_invalid_sequence = TRUE;
                }
                if (is_shim_var) {
                    pcr7_shim_seen = TRUE;
                }
                if (is_audit && audit_on) pcr7_audit_mode_enabled = TRUE;
                if (is_setup && setup_on) pcr7_setup_mode_enabled = TRUE;
                if (is_pk) {
                    pcr7_pk_valid = TRUE;
                    uint8_t vg[16] = { 0 };
                    const uint8_t* vname = NULL;
                    uint64_t vnlen = 0;
                    const uint8_t* vdata = NULL;
                    uint64_t vdlen = 0;
                    if (extract_uefi_var_from_event(payload, event_size, vg, &vname, &vnlen, &vdata, &vdlen) &&
                        (vnlen == 2 || (vnlen == 3 && vname[4] == 0 && vname[5] == 0)) &&
                        match_unicode_name(vname, (size_t)vnlen, L"PK", 2) &&
                        vdlen >= 28 && vdlen <= 65536) {
                        if (check_pk_entry_clean(vdata, vdlen, &pcr7_pk_test_warning)) {
                            pcr7_pk_clean = TRUE;
                        }
                        if (!pcr7_pk_blob) {
                            pcr7_pk_blob = (BYTE*)malloc((size_t)vdlen);
                            if (pcr7_pk_blob) {
                                memcpy(pcr7_pk_blob, vdata, (size_t)vdlen);
                                pcr7_pk_size = (DWORD)vdlen;
                            }
                        }
                        else if (pcr7_pk_size != (DWORD)vdlen || memcmp(pcr7_pk_blob, vdata, (size_t)vdlen) != 0) {
                            pcr7_invalid_sequence = TRUE;
                        }
                    }
                }
                if (is_kek) pcr7_kek_valid = TRUE;
                if (has_ms_kek) pcr7_kek_has_ms = TRUE;
                if (is_db) pcr7_db_valid = TRUE;
                if (has_ms_db) pcr7_db_has_ms_win = TRUE;
                if (has_2011) pcr7_any_2011_cert = TRUE;

                if (is_sb) {
                    if (is_enabled) {
                        if (pcr7_secure_boot_disabled_seen) pcr7_secure_boot_conflict = TRUE;
                        pcr7_secure_boot_enabled = TRUE;
                    }
                    else {
                        if (pcr7_secure_boot_enabled) pcr7_secure_boot_conflict = TRUE;
                        pcr7_secure_boot_disabled_seen = TRUE;
                    }
                }

                BOOL dbx_status = FALSE;
                uint32_t dbx_cnt = 0;
                if (!parse_pcr7_dbx(payload, event_size, &dbx_status, &dbx_cnt)) {
                    printf("[!] PCR 7 error: malformed dbx EFI_SIGNATURE_LIST (size %u).\n", event_size);
                    pcr7_invalid_sequence = TRUE;
                }
                if (dbx_status) {
                    pcr7_dbx_valid = TRUE;
                    pcr7_dbx_entries += dbx_cnt;
                }
            }
            else if (match_et(event_type, TCG_ET_EFI_VARIABLE_AUTHORITY)) {
                if (event_size >= 16 && is_shim_guid(payload)) {
                    pcr7_shim_seen = TRUE;
                }
                else {
                    BOOL is_ca_2023 = FALSE, is_2011 = FALSE, is_2023_3p_bl = FALSE, is_uefi_ca = FALSE;
                    BOOL is_custom_x509 = FALSE, is_non_x509_db = FALSE, is_dbx = FALSE, is_dbt_dbr = FALSE;
                    BYTE cert_sha1[20] = { 0 };
                    char auth_diag[256] = { 0 };
                    pcr7_authority_type auth = classify_pcr7_authority(
                        payload, event_size, pcr7_separator_seen,
                        &is_ca_2023, &is_2011, &is_2023_3p_bl,
                        &is_uefi_ca, &is_custom_x509, &is_non_x509_db,
                        &is_dbx, &is_dbt_dbr, cert_sha1, auth_diag, sizeof(auth_diag));

                    if (is_non_x509_db) {
                        pcr7_non_x509_db_seen = TRUE;
                        if (!diag_non_x509[0]) StringCchCopyA(diag_non_x509, sizeof(diag_non_x509), auth_diag);
                        if (pcr7_separator_seen) {
                            pcr7_non_x509_db_after_sep = TRUE;
                            if (!diag_non_x509_after_sep[0]) StringCchCopyA(diag_non_x509_after_sep, sizeof(diag_non_x509_after_sep), auth_diag);
                        }
                        if (pcr7_windows_auth_count > 0) {
                            pcr7_authority_after_windows = TRUE;
                        }
                    }
                    else if (is_dbt_dbr) {
                        if (pcr7_separator_seen || pcr7_windows_auth_count > 0) {
                            pcr7_unknown_authority_seen = TRUE;
                            if (!diag_unknown_auth[0]) StringCchCopyA(diag_unknown_auth, sizeof(diag_unknown_auth), auth_diag);
                        }
                    }
                    else if (!is_dbx) {
                        if (auth == AUTHORITY_UNKNOWN) {
                            pcr7_unknown_authority_seen = TRUE;
                            if (!diag_unknown_auth[0]) StringCchCopyA(diag_unknown_auth, sizeof(diag_unknown_auth), auth_diag);
                        }
                        else {
                            pcr7_last_authority = auth;
                            pcr7_last_is_ca_2023 = is_ca_2023;
                            if (is_2011) pcr7_any_2011_cert = TRUE;
                            if (is_2023_3p_bl) pcr7_uefi_ca_2023_bootloader_seen = TRUE;
                            if (is_uefi_ca) pcr7_uefi_ca_seen = TRUE;
                            if (is_custom_x509) {
                                pcr7_custom_x509_db_authority_seen = TRUE;
                                if (!diag_custom_x509[0]) StringCchCopyA(diag_custom_x509, sizeof(diag_custom_x509), auth_diag);
                            }

                            if (auth == AUTHORITY_WINDOWS_PRODUCTION_PCA) {
                                pcr7_windows_auth_count++;
                                memcpy(pcr7_last_win_cert_sha1, cert_sha1, 20);
                                pcr7_has_last_win_cert_sha1 = TRUE;
                                pcr7_uefi_ca_after_sep_pending = FALSE;
                            }
                            else {
                                if (auth == AUTHORITY_UEFI_CA && pcr7_separator_seen) {
                                    pcr7_uefi_ca_after_sep_pending = TRUE;
                                    if (!diag_uefi_ca_pcr4[0]) StringCchCopyA(diag_uefi_ca_pcr4, sizeof(diag_uefi_ca_pcr4), auth_diag);
                                }
                                if (pcr7_windows_auth_count == 0) {
                                    pcr7_pre_windows_non_ms_authority_count++;
                                }
                                else {
                                    pcr7_authority_after_windows = TRUE;
                                }
                            }
                        }
                    }
                }
            }
        }

        if (has_sha256_digest) {
            uint8_t concat[64];
            memcpy(concat, reconstructed_sha256[pcr_index], 32);
            memcpy(concat + 32, current_sha256_digest, 32);
            calculate_sha256(concat, 64, reconstructed_sha256[pcr_index]);

            memcpy(concat, reconstructed_sha256_loc0[pcr_index], 32);
            memcpy(concat + 32, current_sha256_digest, 32);
            calculate_sha256(concat, 64, reconstructed_sha256_loc0[pcr_index]);

            pcr_sha256_event_counts[pcr_index]++;
            if (pcr_index == 4 && match_et(event_type, EV_EFI_BOOT_SERVICES_APPLICATION)) {
                pcr4_bsa_count++;
                if (pcr4_separator_seen) pcr4_post_sep_bsa_count++;
                if (pcr7_uefi_ca_after_sep_pending) {
                    pcr7_uefi_ca_verified_pcr4_app = TRUE;
                    pcr7_uefi_ca_after_sep_pending = FALSE;
                }
                if (event_size >= 32) {
                    uint64_t dp_len = 0;
                    memcpy(&dp_len, payload + 24, 8);
                    if (dp_len > 0 && dp_len <= (uint64_t)(event_size - 32)) {
                        BOOL has_disk = FALSE, has_net = FALSE;
                        if (!inspect_efi_device_path_types(payload + 32, (size_t)dp_len, &has_disk, &has_net)) {
                            pcr4_pre_sep_external_app_seen = TRUE;
                        }
                        if (!pcr4_separator_seen && (has_disk || has_net)) {
                            pcr4_pre_sep_external_app_seen = TRUE;
                        }
                        if (pcr4_separator_seen && has_net) {
                            pcr4_net_boot_seen = TRUE;
                        }
                    }
                }

                BOOL seen_hash = FALSE;
                for (uint32_t d = 0; d < pcr4_distinct_bsa_count; d++) {
                    if (memcmp(pcr4_bsa_digests[d], current_sha256_digest, 32) == 0) {
                        seen_hash = TRUE;
                        break;
                    }
                }
                if (!seen_hash && pcr4_distinct_bsa_count < 16) {
                    memcpy(pcr4_bsa_digests[pcr4_distinct_bsa_count], current_sha256_digest, 32);
                    pcr4_distinct_bsa_count++;
                }
            }
        }
        if (has_sha1_digest) {
            uint8_t concat1[40];
            memcpy(concat1, reconstructed_sha1[pcr_index], 20);
            memcpy(concat1 + 20, current_sha1_digest, 20);
            calculate_sha1(concat1, 40, reconstructed_sha1[pcr_index]);
            pcr_sha1_event_counts[pcr_index]++;

            if (pcr_index == 4) {
                if (match_et(event_type, EV_EFI_BOOT_SERVICES_APPLICATION)) {
                    pcr4_bsa_seen = TRUE;
                }
                else if (match_et(event_type, TCG_ET_SEPARATOR) && !pcr4_bsa_seen) {
                    memcpy(pcr4_after_sep_sha1, reconstructed_sha1[4], 20);
                    pcr4_after_sep_sha1_valid = TRUE;
                }
            }
            else if (pcr_index == 7 && pcr7_separator_seen) {
                if (pcr7_post_sep_sha1_count < 64) {
                    memcpy(pcr7_post_sep_sha1[pcr7_post_sep_sha1_count], reconstructed_sha1[7], 20);
                    pcr7_post_sep_sha1_count++;
                }
            }
        }
    }

    free(log_buffer);
    log_buffer = NULL;

    if (!log_format_valid || pcr7_invalid_sequence || pcr7_db_sha1s.oom) {
        printf("[-] Attestation rejected: Malformed TCG Event Log or invalid PCR 7 sequence (format_ok=%d, pcr7_invalid=%d, db_oom=%d).\n",
            log_format_valid, pcr7_invalid_sequence, pcr7_db_sha1s.oom);
        goto cleanup;
    }

    if (!pcr7_secure_boot_enabled || pcr7_secure_boot_disabled_seen || pcr7_secure_boot_conflict ||
        pcr7_audit_mode_enabled || pcr7_setup_mode_enabled) {
        printf("[-] Attestation rejected: Invalid Secure Boot state in PCR 7 (SB=%d, SB_disabled=%d, Conflict=%d, AuditMode=%d, SetupMode=%d).\n",
            pcr7_secure_boot_enabled, pcr7_secure_boot_disabled_seen, pcr7_secure_boot_conflict,
            pcr7_audit_mode_enabled, pcr7_setup_mode_enabled);
        goto cleanup;
    }

    if (!pcr7_pk_valid || !pcr7_kek_valid || !pcr7_kek_has_ms || !pcr7_db_valid || !pcr7_db_has_ms_win || !pcr7_dbx_valid) {
        printf("[-] Attestation rejected: Invalid Secure Boot variables in PCR 7 (PK=%d, KEK=%d, MS_KEK=%d, db=%d, MS_db=%d, dbx=%d).\n",
            pcr7_pk_valid, pcr7_kek_valid, pcr7_kek_has_ms, pcr7_db_valid, pcr7_db_has_ms_win, pcr7_dbx_valid);
        goto cleanup;
    }

    if (pcr7_dbx_entries < 32) {
        printf("[!] Warning: Secure Boot dbx contains unusually few revocations (%u); older vulnerable bootloaders may not be blocked.\n",
            pcr7_dbx_entries);
    }

    if (!pcr7_pk_clean) {
        printf("[-] Attestation rejected: Platform Key (PK) in PCR 7 is invalid or contains a Linux/custom enrollment marker.\n");
        goto cleanup;
    }

    if (pcr7_pk_test_warning) {
        printf("[!] Warning: Platform Key (PK) uses an untrusted test certificate ('DO NOT TRUST'/'DO NOT SHIP' - PKfail).\n");
    }

    if (pcr7_shim_seen || pcr7_uefi_ca_2023_bootloader_seen) {
        printf("[-] Attestation rejected: Linux/3rd-party bootloader authority detected in PCR 7 (shim=%d, uefi_ca_2023_bl=%d).\n",
            pcr7_shim_seen, pcr7_uefi_ca_2023_bootloader_seen);
        goto cleanup;
    }

    if (pcr7_custom_x509_db_authority_seen) {
        printf("[-] Attestation rejected: Non-Microsoft X.509 certificate authority in PCR 7 (%s).\n", diag_custom_x509);
        goto cleanup;
    }

    if (pcr7_non_x509_db_after_sep) {
        printf("[-] Attestation rejected: Hash/non-X.509 db authority evaluated after EV_SEPARATOR in PCR 7 (%s).\n", diag_non_x509_after_sep);
        goto cleanup;
    }

    if (pcr7_non_x509_db_seen && (pcr4_post_sep_bsa_count > 1 || pcr4_pre_sep_external_app_seen)) {
        printf("[-] Attestation rejected: Hash/non-X.509 db authority paired with external/chained PCR 4 apps=%u (%s).\n",
            pcr4_distinct_bsa_count, diag_non_x509);
        goto cleanup;
    }

    if (pcr7_unknown_authority_seen) {
        printf("[-] Attestation rejected: Unrecognized EV_EFI_VARIABLE_AUTHORITY event in PCR 7 (%s).\n", diag_unknown_auth);
        goto cleanup;
    }

    if (pcr7_uefi_ca_verified_pcr4_app) {
        printf("[-] Attestation rejected: UEFI CA authority verified a PCR 4 boot application after EV_SEPARATOR without a PCR 2 driver (%s).\n",
            diag_uefi_ca_pcr4);
        goto cleanup;
    }

    if (pcr7_uefi_ca_seen && (pcr4_post_sep_bsa_count > 1 || pcr4_pre_sep_external_app_seen)) {
        printf("[-] Attestation rejected: UEFI CA chainloader executed before Windows Boot Manager (PCR 4 distinct_apps=%u, post_sep_apps=%u).\n",
            pcr4_distinct_bsa_count, pcr4_post_sep_bsa_count);
        goto cleanup;
    }

    if (pcr7_pre_windows_non_ms_authority_count > 1) {
        printf("[-] Attestation rejected: Multiple pre-Windows authorities (%u) detected in PCR 7.\n",
            pcr7_pre_windows_non_ms_authority_count);
        goto cleanup;
    }

    if (pcr7_authority_after_windows) {
        printf("[-] Attestation rejected: Unauthorized authority observed after Windows Boot Manager in PCR 7.\n");
        goto cleanup;
    }

    if (pcr7_windows_auth_count == 0 || pcr7_last_authority != AUTHORITY_WINDOWS_PRODUCTION_PCA) {
        printf("[-] Attestation rejected: Terminal Windows Boot Manager authority missing or invalid in PCR 7 (win_count=%u, last_auth=%d).\n",
            pcr7_windows_auth_count, (int)pcr7_last_authority);
        goto cleanup;
    }

    if (!pcr7_has_last_win_cert_sha1 || !db_sha1_list_contains(&pcr7_db_sha1s, pcr7_last_win_cert_sha1)) {
        printf("[-] Attestation rejected: Terminal Windows Boot Manager authority certificate missing from logged Secure Boot db.\n");
        goto cleanup;
    }

    if (!pcr7_separator_seen || pcr7_separator_count < 1 || pcr7_separator_count > 2) {
        printf("[-] Attestation rejected: Invalid PCR 7 separator count (%u) or separator missing.\n", pcr7_separator_count);
        goto cleanup;
    }

    if (!pcr4_separator_seen || pcr4_separator_count < 1 || pcr4_separator_count > 2 ||
        pcr4_bsa_count == 0 || pcr4_post_sep_bsa_count != 1 ||
        pcr4_returning_from_app_seen || pcr4_pre_sep_external_app_seen || pcr4_net_boot_seen) {
        printf("[-] Attestation rejected: PCR 4 bootloader chainloading detected (sep=%d, sep_cnt=%u, total_apps=%u, post_sep_apps=%u, returned=%d, pre_ext=%d, net=%d).\n",
            pcr4_separator_seen, pcr4_separator_count, pcr4_bsa_count, pcr4_post_sep_bsa_count,
            pcr4_returning_from_app_seen, pcr4_pre_sep_external_app_seen, pcr4_net_boot_seen);
        goto cleanup;
    }

    if (pcr_sha256_event_counts[11] == 0 || pcr_sha256_event_counts[12] == 0 ||
        !sipa_state.sawTrustBoundary || !sipa_state.sawCodeIntegrity) {
        printf("[-] Attestation rejected: TCG Event Log lacks required Windows Measured Boot / SIPA events in PCR 11-12.\n");
        goto cleanup;
    }

    if (sipa_state.bootDebugging || sipa_state.osKernelDebug || sipa_state.codeIntegrityDisabled ||
        sipa_state.testSigning || sipa_state.winPe || sipa_state.hypervisorDebug ||
        sipa_state.nosigcheck || sipa_state.imageUnvalidated) {
        printf("[-] Attestation rejected: Unsafe Windows SIPA boot configuration detected (BootDbg=%d KernDbg=%d CI_Off=%d TestSign=%d WinPE=%d HvDbg=%d NoSig=%d UnvalImg=%d).\n",
            sipa_state.bootDebugging, sipa_state.osKernelDebug, sipa_state.codeIntegrityDisabled,
            sipa_state.testSigning, sipa_state.winPe, sipa_state.hypervisorDebug,
            sipa_state.nosigcheck, sipa_state.imageUnvalidated);
        goto cleanup;
    }

    if (sipa_state.flightSigning) {
        printf("[!] Warning: Windows Flight Signing is enabled in SIPA.\n");
    }
    if (sipa_state.safeMode) {
        printf("[!] Warning: Windows booted in Safe Mode according to SIPA.\n");
    }

    if (!check_live_code_integrity()) {
        goto cleanup;
    }

    UEFI_LIVE_CAPS uefi_caps = { 0 };
    if (!check_live_uefi_firmware_and_variables(pcr7_pk_blob, pcr7_pk_size, &uefi_caps)) {
        goto cleanup;
    }

    if (!pcr7_last_is_ca_2023) {
        printf("[!] Warning: Windows Boot Manager was verified using the legacy 2011 Secure Boot PCA instead of Windows UEFI CA 2023; bypasses using older bootloaders might be possible.\n");
    }
    else if (pcr7_any_2011_cert) {
        printf("[!] Warning: Windows booted with 2023 Secure Boot CA, while firmware db still retains 2011 certificates (older 2011-signed bootloaders remain trusted unless revoked in dbx).\n");
    }

    TPM_QUOTE_VERIFICATION_RESULT quote_res = { 0 };
    if (!tpm_quote_and_read_pcrs_0_15(h_tbs_context, ek_cert, &quote_res)) {
        printf("[-] Attestation rejected: Failed to generate or verify dual-bank hardware TPM Quote (PCR 0-15).\n");
        goto cleanup;
    }

    if (quote_res.hasStartupClearFlags && (quote_res.tpmStartupClearFlags & 0x06U) != 0x06U) {
        printf("[-] Attestation rejected: TPM storage/endorsement hierarchy disabled (TPMA_STARTUP_CLEAR=0x%08X).\n",
            quote_res.tpmStartupClearFlags);
        goto cleanup;
    }

    if (quote_res.hasPermanentFlags && (quote_res.tpmPermanentFlags & 0x00000200U) != 0) {
        printf("[!] Warning: TPM reports Dictionary Attack Lockout active.\n");
    }

    if (quote_res.sha1RefusedInQuote) {
        printf("[-] Attestation rejected: TPM refused or omitted SHA-1 bank in TPM2_Quote while SHA-1 PCRs are allocated/readable (possible TCG 1.2 / SHA-1 bypass).\n");
        goto cleanup;
    }

    if (!quote_res.quoteSignatureValid || !quote_res.quoteMatchesHardwarePcrs || !quote_res.sha256Quoted || !quote_res.hwSha256Valid[7]) {
        printf("[-] Attestation rejected: Signed TPM Quote failed cryptographic verification against hardware PCRs.\n");
        goto cleanup;
    }

    if (spec_has_sha1 && !quote_res.sha1AllocatedInTpm) {
        printf("[-] Attestation rejected: TCG2 Event Log advertises SHA-1 bank, but hardware TPM has no SHA-1 PCR bank allocated.\n");
        goto cleanup;
    }

    if (spec_has_sha1 && quote_res.sha1AllocatedInTpm &&
        (missing_sha1_digest_in_log || pcr_sha1_event_counts[11] == 0 || pcr_sha1_event_counts[12] == 0)) {
        printf("[-] Attestation rejected: TCG2 Event Log omits required SHA-1 digests while SHA-1 bank is active (missing=%d, pcr11=%u, pcr12=%u).\n",
            missing_sha1_digest_in_log, pcr_sha1_event_counts[11], pcr_sha1_event_counts[12]);
        goto cleanup;
    }

    if (!quote_res.sha1AllocatedInTpm) {
        printf("[!] Warning: Motherboard/TPM has the SHA-1 PCR bank disabled/unallocated (SHA-1 supported in silicon: %s). This is a warning because platform supports disabling SHA-1, reducing cross-bank detection of TCG 1.2 bypasses.\n",
            quote_res.sha1SupportedInTpm ? "yes" : "no");
    }
    else if (quote_res.pcrAllocateImplemented || uefi_caps.hasSetPcrBanks || uefi_caps.hasTcg2ConfigInfo ||
        (uefi_caps.hasPPFlags && (uefi_caps.ppFlags & 0x80U) == 0)) {
        printf("[!] Warning: Motherboard/TPM supports disabling the SHA-1 PCR bank (%s%s%s; ChangePCRs PP required: %s).\n",
            quote_res.pcrAllocateImplemented ? "TPM2_PCR_Allocate" : "",
            (quote_res.pcrAllocateImplemented && (uefi_caps.hasSetPcrBanks || uefi_caps.hasTcg2ConfigInfo)) ? "+" : "",
            uefi_caps.hasSetPcrBanks ? "UEFI_SetPcrBanks" : (uefi_caps.hasTcg2ConfigInfo ? "Tcg2ConfigInfo" : (!quote_res.pcrAllocateImplemented ? "Tcg2PhysicalPresenceFlags" : "")),
            uefi_caps.hasPPFlags ? ((uefi_caps.ppFlags & 0x80U) ? "yes" : "no") : "unknown");
    }

    if (!spec_has_sha1 && quote_res.sha1ReadableViaPcrRead) {
        for (int p = 0; p <= 15; p++) {
            if (quote_res.hwSha1Valid[p] && !is_sha1_pcr_trivial_or_capped(quote_res.hwSha1[p], p)) {
                printf("[-] Attestation rejected: Hardware TPM SHA-1 PCR %d contains non-trivial boot measurements while TCG2 event log omits SHA-1 (TCG 1.2 / SHA-1 bypass detected).\n", p);
                print_hex_bytes("    Hardware SHA-1: ", quote_res.hwSha1[p], 20);
                goto cleanup;
            }
        }
    }

    if (!quote_res.hwSha256Valid[0] || is_sha256_all_zero(quote_res.hwSha256[0]) || pcr_sha256_event_counts[0] == 0) {
        printf("[-] Attestation rejected: Hardware SHA-256 PCR 0 is uninitialized (all-zero).\n");
        goto cleanup;
    }

    for (int p = 1; p <= 7; p++) {
        if (!quote_res.hwSha256Valid[p] || is_sha256_all_zero(quote_res.hwSha256[p])) {
            printf("[-] Attestation rejected: Hardware SHA-256 PCR %d is uninitialized or missing from TPM Quote.\n", p);
            goto cleanup;
        }
        if (memcmp(quote_res.hwSha256[p], reconstructed_sha256[p], 32) != 0) {
            printf("[-] Attestation rejected: Hardware SHA-256 PCR %d does NOT match TCG Event Log PCR %d (spoofed or stale TCG log).\n", p, p);
            print_hex_bytes("    Hardware PCR: ", quote_res.hwSha256[p], 32);
            print_hex_bytes("    TCG Log  PCR: ", reconstructed_sha256[p], 32);
            goto cleanup;
        }
    }

    BOOL pcr4_sha256_matches = (quote_res.hwSha256Valid[4] &&
        memcmp(quote_res.hwSha256[4], reconstructed_sha256[4], 32) == 0);

    BOOL pcr7_sha1_matches = TRUE;
    if (spec_has_sha1) {
        BOOL pcr4_sha1_matches = (quote_res.hwSha1Valid[4] &&
            memcmp(quote_res.hwSha1[4], reconstructed_sha1[4], 20) == 0);
        BOOL pcr4_at_sep_sha1 = (quote_res.hwSha1Valid[4] && pcr4_after_sep_sha1_valid &&
            memcmp(quote_res.hwSha1[4], pcr4_after_sep_sha1, 20) == 0);
        BOOL pcr4_sha1_trivial = (quote_res.hwSha1Valid[4] &&
            is_sha1_pcr_trivial_or_capped(quote_res.hwSha1[4], 4));

        pcr7_sha1_matches = (!quote_res.hwSha1Valid[7] ||
            memcmp(quote_res.hwSha1[7], reconstructed_sha1[7], 20) == 0);
        BOOL pcr7_sha1_trivial = (quote_res.hwSha1Valid[7] &&
            is_sha1_pcr_trivial_or_capped(quote_res.hwSha1[7], 7));
        BOOL pcr7_post_sep_matched = FALSE;
        if (quote_res.hwSha1Valid[7]) {
            for (uint32_t i = 0; i < pcr7_post_sep_sha1_count; i++) {
                if (memcmp(quote_res.hwSha1[7], pcr7_post_sep_sha1[i], 20) == 0) {
                    pcr7_post_sep_matched = TRUE;
                    break;
                }
            }
        }

        BOOL pcr2_cross_bank_contradiction = (quote_res.hwSha256Valid[2] &&
            memcmp(quote_res.hwSha256[2], reconstructed_sha256[2], 32) == 0 &&
            quote_res.hwSha1Valid[2] &&
            memcmp(quote_res.hwSha1[2], reconstructed_sha1[2], 20) != 0);

        if (!pcr7_sha1_matches) {
            BOOL benign_isolated_pcr7_quirk = (pcr4_sha256_matches && pcr4_sha1_matches && !pcr2_cross_bank_contradiction);
            BOOL benign_sha1_disabled_or_capped = (pcr7_sha1_trivial && (!quote_res.hwSha1Valid[4] || pcr4_sha1_matches || pcr4_sha1_trivial));
            BOOL benign_sha1_stopped_post_sep = (pcr7_post_sep_matched && (pcr4_sha1_matches || pcr4_at_sep_sha1));

            if (benign_isolated_pcr7_quirk) {
                printf("[!] Warning: Hardware SHA-1 PCR 7 diverges from TCG log, while SHA-256 PCR 7 and dual-bank PCR 4 match (firmware/BootGuard SHA-1 PCR 7 quirk).\n");
                print_hex_bytes("    Hardware SHA-1 PCR 7: ", quote_res.hwSha1[7], 20);
                print_hex_bytes("    TCG Log  SHA-1 PCR 7: ", reconstructed_sha1[7], 20);
            }
            else if (benign_sha1_disabled_or_capped || benign_sha1_stopped_post_sep) {
                printf("[!] Warning: Hardware SHA-1 PCR 7 reflects capped/partial SHA-1 measurement while SHA-256 PCR 7 matches TCG log.\n");
                print_hex_bytes("    Hardware SHA-1 PCR 7: ", quote_res.hwSha1[7], 20);
                print_hex_bytes("    TCG Log  SHA-1 PCR 7: ", reconstructed_sha1[7], 20);
            }
            else {
                printf("[-] Attestation rejected: Cross-bank contradiction in PCR 7 (SHA-256 matches TCG log, SHA-1 diverges - TCG 1.2 / SHA-1 bypass detected).\n");
                print_hex_bytes("    Hardware SHA-1 PCR 7: ", quote_res.hwSha1[7], 20);
                print_hex_bytes("    TCG Log  SHA-1 PCR 7: ", reconstructed_sha1[7], 20);
                if (quote_res.hwSha1Valid[4]) {
                    print_hex_bytes("    Hardware SHA-1 PCR 4: ", quote_res.hwSha1[4], 20);
                    print_hex_bytes("    TCG Log  SHA-1 PCR 4: ", reconstructed_sha1[4], 20);
                }
                goto cleanup;
            }
        }

        if (pcr4_sha256_matches && quote_res.hwSha1Valid[4] && !pcr4_sha1_matches) {
            BOOL benign_pcr4_sha1_disabled = (pcr4_sha1_trivial && (!quote_res.hwSha1Valid[7] || pcr7_sha1_trivial));
            BOOL benign_pcr4_stopped_post_sep = (pcr4_at_sep_sha1 && (pcr7_sha1_matches || pcr7_post_sep_matched));
            if (!benign_pcr4_sha1_disabled && !benign_pcr4_stopped_post_sep) {
                printf("[-] Attestation rejected: Cross-bank contradiction in PCR 4 (SHA-256 matches TCG log, SHA-1 diverges - TCG 1.2 / SHA-1 bypass detected).\n");
                print_hex_bytes("    Hardware SHA-1 PCR 4: ", quote_res.hwSha1[4], 20);
                print_hex_bytes("    TCG Log  SHA-1 PCR 4: ", reconstructed_sha1[4], 20);
                goto cleanup;
            }
        }
    }

    TPM_HARDWARE_IDENTITY hw_id = { 0 };
    if (tpm_read_hardware_identity(&hw_id) && hw_id.hasAcpiTpm2Table && hw_id.hasAcpiTcpaTable) {
        if (hw_id.acpiTcpaLasa != 0 || !quote_res.sha1AllocatedInTpm || !pcr4_sha256_matches || !pcr7_sha1_matches) {
            printf("[-] Attestation rejected: Legacy ACPI TCPA table active on TPM 2.0 platform (TCG 1.2 compatibility bypass detected).\n");
            goto cleanup;
        }
        printf("[!] Warning: Legacy ACPI TCPA table present on TPM 2.0 platform.\n");
    }

    if (startup_locality > 0 && quote_res.hwSha256Valid[0]) {
        if (memcmp(quote_res.hwSha256[0], reconstructed_sha256[0], 32) != 0 &&
            memcmp(quote_res.hwSha256[0], reconstructed_sha256_loc0[0], 32) == 0) {
            printf("[-] Attestation rejected: PCR 0 matches Locality 0 replay of a StartupLocality=%u log (TPM2_PCR_Extend spoof detected).\n", startup_locality);
            goto cleanup;
        }
    }

    for (int p = 8; p <= 10; p++) {
        if (!quote_res.hwSha256Valid[p]) {
            printf("[-] Attestation rejected: Hardware SHA-256 PCR %d missing from TPM Quote.\n", p);
            goto cleanup;
        }
        if (memcmp(quote_res.hwSha256[p], reconstructed_sha256[p], 32) != 0 ||
            (!is_sha256_all_zero(quote_res.hwSha256[p]) && is_sha256_all_zero(reconstructed_sha256[p]))) {
            printf("[-] Attestation rejected: Unexpected or unlogged measurement in SHA-256 PCR %d.\n", p);
            print_hex_bytes("    Hardware PCR: ", quote_res.hwSha256[p], 32);
            print_hex_bytes("    TCG Log  PCR: ", reconstructed_sha256[p], 32);
            goto cleanup;
        }
        if (spec_has_sha1 && quote_res.sha1AllocatedInTpm && quote_res.hwSha1Valid[p] &&
            memcmp(quote_res.hwSha1[p], reconstructed_sha1[p], 20) != 0 &&
            !is_sha1_pcr_trivial_or_capped(quote_res.hwSha1[p], p)) {
            printf("[-] Attestation rejected: Hardware SHA-1 PCR %d diverges from TCG Event Log.\n", p);
            print_hex_bytes("    Hardware SHA-1: ", quote_res.hwSha1[p], 20);
            print_hex_bytes("    TCG Log  SHA-1: ", reconstructed_sha1[p], 20);
            goto cleanup;
        }
    }

    for (int p = 11; p <= 15; p++) {
        if (!quote_res.hwSha256Valid[p] || memcmp(quote_res.hwSha256[p], reconstructed_sha256[p], 32) != 0) {
            printf("[-] Attestation rejected: Hardware SHA-256 PCR %d does NOT match Windows TCG Event Log.\n", p);
            if (quote_res.hwSha256Valid[p]) print_hex_bytes("    Hardware PCR: ", quote_res.hwSha256[p], 32);
            print_hex_bytes("    TCG Log  PCR: ", reconstructed_sha256[p], 32);
            goto cleanup;
        }
        if (spec_has_sha1 && quote_res.sha1AllocatedInTpm && quote_res.hwSha1Valid[p] &&
            (pcr_sha1_event_counts[p] > 0 || !is_sha1_pcr_trivial_or_capped(quote_res.hwSha1[p], p)) &&
            memcmp(quote_res.hwSha1[p], reconstructed_sha1[p], 20) != 0) {
            printf("[-] Attestation rejected: Hardware SHA-1 PCR %d does NOT match Windows TCG Event Log.\n", p);
            print_hex_bytes("    Hardware SHA-1: ", quote_res.hwSha1[p], 20);
            print_hex_bytes("    TCG Log  SHA-1: ", reconstructed_sha1[p], 20);
            goto cleanup;
        }
    }

    if (quote_res.hwSha256Valid[0] && memcmp(quote_res.hwSha256[0], reconstructed_sha256[0], 32) != 0) {
        printf("[!] Warning: Hardware SHA-256 PCR 0 does NOT match TCG event log (non-fatal).\n");
    }
    if (spec_has_sha1 && quote_res.hwSha1Valid[0] && memcmp(quote_res.hwSha1[0], reconstructed_sha1[0], 20) != 0) {
        printf("[!] Warning: Hardware SHA-1 PCR 0 does NOT match TCG event log (non-fatal).\n");
    }

    attested = TRUE;

cleanup:
    db_sha1_list_free(&pcr7_db_sha1s);
    if (log_buffer) free(log_buffer);
    if (pcr7_pk_blob) free(pcr7_pk_blob);
    if (h_tbs_context) Tbsip_Context_Close(h_tbs_context);
    return attested;
}