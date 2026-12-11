#include "tpm.h"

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

static BOOL is_shim_guid(const uint8_t* guid16) {
    if (!guid16) return FALSE;
    /* 605dab50-e046-4300-abb6-3dd810dd8b23 (shim MokList / MokListRT / SbatLevel / MokSBState) */
    static const uint8_t shim_gv_guid[16] = {
        0x50, 0xAB, 0x5D, 0x60, 0x46, 0xE0, 0x00, 0x43,
        0xAB, 0xB6, 0x3D, 0xD8, 0x10, 0xDD, 0x8B, 0x23
    };
    /* 605dac50-3784-4652-b2a7-717e91d3da77 */
    static const uint8_t shim_lock_guid[16] = {
        0x50, 0xAC, 0x5D, 0x60, 0x84, 0x37, 0x52, 0x46,
        0xB2, 0xA7, 0x71, 0x7E, 0x91, 0xD3, 0xDA, 0x77
    };
    return (memcmp(guid16, shim_gv_guid, 16) == 0 || memcmp(guid16, shim_lock_guid, 16) == 0);
}

static BOOL validate_esl_framing(const uint8_t* var_data, uint64_t data_len) {
    if (!var_data || data_len < 28) return FALSE;
    size_t offset = 0;
    while (offset + 28 <= data_len) {
        uint32_t list_size = 0, header_size = 0, sig_size = 0;
        memcpy(&list_size, var_data + offset + 16, 4);
        memcpy(&header_size, var_data + offset + 20, 4);
        memcpy(&sig_size, var_data + offset + 24, 4);
        if (list_size < 28 + header_size || offset + list_size > data_len || sig_size == 0) {
            return FALSE;
        }
        offset += list_size;
    }
    return (offset == data_len);
}

static BOOL validate_single_distro_moklist(const uint8_t* var_data, uint64_t data_len, char* out_cert_subj, size_t out_cap) {
    if (out_cert_subj && out_cap > 0) out_cert_subj[0] = '\0';
    if (!var_data || data_len < 28) return FALSE;

    static const uint8_t efi_cert_x509_guid[16] = {
        0xA1, 0x59, 0xC0, 0xA5, 0xE4, 0x94, 0xA7, 0x4A,
        0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72
    };

    uint32_t x509_count = 0;
    uint32_t other_count = 0;
    size_t offset = 0;

    while (offset + 28 <= data_len) {
        uint32_t list_size = 0, header_size = 0, sig_size = 0;
        memcpy(&list_size, var_data + offset + 16, 4);
        memcpy(&header_size, var_data + offset + 20, 4);
        memcpy(&sig_size, var_data + offset + 24, 4);

        if (list_size < 28 + header_size || offset + list_size > data_len || sig_size <= 16) {
            return FALSE;
        }

        uint32_t payload_bytes = list_size - (28 + header_size);
        if ((payload_bytes % sig_size) != 0) {
            return FALSE;
        }
        uint32_t num_sigs = payload_bytes / sig_size;

        if (memcmp(var_data + offset, efi_cert_x509_guid, 16) == 0) {
            size_t sig_off = offset + 28 + header_size;
            for (uint32_t s = 0; s < num_sigs; s++) {
                PCCERT_CONTEXT ctx = CertCreateCertificateContext(
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    var_data + sig_off + 16,
                    (DWORD)(sig_size - 16));
                if (!ctx) {
                    return FALSE;
                }
                if (x509_count == 0 && out_cert_subj && out_cap > 0) {
                    CertGetNameStringA(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, out_cert_subj, (DWORD)out_cap);
                }
                CertFreeCertificateContext(ctx);
                x509_count++;
                sig_off += sig_size;
            }
        }
        else {
            other_count += num_sigs;
        }

        offset += list_size;
    }

    if (offset != data_len) return FALSE;
    return (x509_count == 1 && other_count == 0);
}

static void inspect_shim_authority_variable(
    const uint8_t* payload,
    uint32_t event_size,
    BOOL* io_sbat_valid,
    BOOL* io_moklist_single_cert,
    BOOL* io_mok_tampered,
    char* out_mok_subj,
    size_t out_mok_cap)
{
    if (!payload || event_size < 32) {
        *io_mok_tampered = TRUE;
        return;
    }

    uint64_t name_len = 0, data_len = 0;
    memcpy(&name_len, payload + 16, 8);
    memcpy(&data_len, payload + 24, 8);
    if (name_len > 256) {
        *io_mok_tampered = TRUE;
        return;
    }

    size_t name_bytes = (size_t)name_len * sizeof(WCHAR);
    if (32 + name_bytes > event_size || 32 + name_bytes + data_len != event_size) {
        *io_mok_tampered = TRUE;
        return;
    }

    char guid_str[40] = { 0 };
    char var_name[128] = { 0 };
    format_guid_str(payload, guid_str);
    format_utf16_ascii(payload + 32, name_len, var_name, sizeof(var_name));
    const uint8_t* var_data = payload + 32 + name_bytes;

    if (_stricmp(var_name, "SbatLevel") == 0) {
        if (data_len >= 12 && memcmp(var_data, "sbat,1,", 7) == 0) {
            *io_sbat_valid = TRUE;
        }
        else {
            printf("[!] PCR 7 rejected: Invalid or forged shim SbatLevel (%s DataLen=%llu).\n",
                guid_str, (unsigned long long)data_len);
            *io_mok_tampered = TRUE;
        }
    }
    else if (_stricmp(var_name, "MokListRT") == 0 || _stricmp(var_name, "MokList") == 0) {
        if (validate_single_distro_moklist(var_data, data_len, out_mok_subj, out_mok_cap)) {
            *io_moklist_single_cert = TRUE;
        }
        else {
            printf("[!] PCR 7 rejected: Custom or multiple MOK keys/hashes enrolled in %s (DataLen=%llu).\n",
                var_name, (unsigned long long)data_len);
            *io_mok_tampered = TRUE;
        }
    }
    else if (_stricmp(var_name, "MokListXRT") == 0 || _stricmp(var_name, "MokListX") == 0) {
        if (data_len > 0 && !validate_esl_framing(var_data, data_len)) {
            printf("[!] PCR 7 rejected: Malformed %s revocation list.\n", var_name);
            *io_mok_tampered = TRUE;
        }
    }
    else if (_stricmp(var_name, "MokListTrusted") == 0) {
        if (data_len != 1 || var_data[0] != 0x01) {
            printf("[!] PCR 7 rejected: MokListTrusted is disabled.\n");
            *io_mok_tampered = TRUE;
        }
    }
    else if (_stricmp(var_name, "MokSBState") == 0 || _stricmp(var_name, "MokSBStateRT") == 0) {
        printf("[!] PCR 7 rejected: Shim Secure Boot validation disabled (%s).\n", var_name);
        *io_mok_tampered = TRUE;
    }
    else {
        printf("[!] PCR 7 rejected: Unexpected shim variable GUID=%s Name='%s' DataLen=%llu.\n",
            guid_str, var_name[0] ? var_name : "(unknown)", (unsigned long long)data_len);
        *io_mok_tampered = TRUE;
    }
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

        if (list_size < 28 + header_size || offset + list_size > data_len) break;

        if (memcmp(var_data + offset, efi_cert_x509_guid, 16) == 0 && sig_size > 16) {
            size_t sig_off = offset + 28 + header_size;
            size_t list_end = offset + list_size;
            while (sig_off + sig_size <= list_end) {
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
            while (sig_off + sig_size <= list_end) {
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
    BOOL* out_has_2011_ms_cert)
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

        if (list_size < 28 + header_size || offset + list_size > data_len) break;

        if (memcmp(var_data + offset, efi_cert_x509_guid, 16) == 0 && sig_size > 16) {
            size_t sig_off = offset + 28 + header_size;
            size_t list_end = offset + list_size;
            while (sig_off + sig_size <= list_end) {
                PCCERT_CONTEXT ctx = CertCreateCertificateContext(
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    var_data + sig_off + 16,
                    (DWORD)(sig_size - 16));
                if (ctx) {
                    BYTE sha1[20] = { 0 };
                    DWORD cb_sha1 = sizeof(sha1);
                    if (CertGetCertificateContextProperty(ctx, CERT_SHA1_HASH_PROP_ID, sha1, &cb_sha1) && cb_sha1 == 20) {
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
    BOOL* out_is_pk,
    BOOL* out_is_kek,
    BOOL* out_has_ms_kek,
    BOOL* out_is_db,
    BOOL* out_has_ms_win_db,
    BOOL* out_has_2011_db,
    BOOL* out_is_shim_var)
{
    if (out_is_secure_boot) *out_is_secure_boot = FALSE;
    if (out_is_enabled) *out_is_enabled = FALSE;
    if (out_is_audit_mode) *out_is_audit_mode = FALSE;
    if (out_audit_enabled) *out_audit_enabled = FALSE;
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
    if (32 + name_bytes > event_size || 32 + name_bytes + data_len != event_size) return FALSE;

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
                inspect_efi_signature_list_db(var_data, data_len, out_has_ms_win_db, out_has_2011_db);
            }
        }
    }

    return TRUE;
}

static BOOL parse_pcr7_dbx(const uint8_t* payload, uint32_t event_size, BOOL* out_dbx_valid) {
    if (out_dbx_valid) *out_dbx_valid = FALSE;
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
    if (32 + name_bytes > event_size || 32 + name_bytes + data_len != event_size) return FALSE;

    if (!match_unicode_name(payload + 32, (size_t)name_len, L"dbx", 3)) {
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

        if (list_size < 28 + header_size || offset + list_size > data_len) {
            return FALSE;
        }
        if (sig_size == 0) {
            return FALSE;
        }

        const uint8_t* sig_type = var_data + offset;
        if (memcmp(sig_type, efi_cert_sha256_guid, 16) == 0 ||
            memcmp(sig_type, efi_cert_x509_guid, 16) == 0) {
            uint32_t payload_bytes = list_size - (28 + header_size);
            valid_entries += (payload_bytes / sig_size);
        }

        offset += list_size;
    }

    if (offset != data_len) return FALSE;

    if (valid_entries > 0 && out_dbx_valid) {
        *out_dbx_valid = TRUE;
    }

    return TRUE;
}

static pcr7_authority_type classify_pcr7_authority(
    const uint8_t* payload,
    uint32_t event_size,
    BOOL* out_is_windows_uefi_ca_2023,
    BOOL* out_is_legacy_2011_cert,
    BOOL* out_is_2023_3p_bootloader_ca,
    BOOL* out_is_custom_x509_db,
    BOOL* out_is_dbx_event)
{
    if (out_is_windows_uefi_ca_2023) *out_is_windows_uefi_ca_2023 = FALSE;
    if (out_is_legacy_2011_cert) *out_is_legacy_2011_cert = FALSE;
    if (out_is_2023_3p_bootloader_ca) *out_is_2023_3p_bootloader_ca = FALSE;
    if (out_is_custom_x509_db) *out_is_custom_x509_db = FALSE;
    if (out_is_dbx_event) *out_is_dbx_event = FALSE;
    if (!payload || event_size < 32) return AUTHORITY_UNKNOWN;

    static const uint8_t efi_image_security_database_guid[16] = {
        0xCB, 0xB2, 0x19, 0xD7, 0x3A, 0x3D, 0x96, 0x45,
        0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F
    };
    static const uint8_t efi_global_variable_guid[16] = {
        0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11,
        0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C
    };

    if (memcmp(payload, efi_image_security_database_guid, 16) != 0 &&
        memcmp(payload, efi_global_variable_guid, 16) != 0) {
        return AUTHORITY_UNKNOWN;
    }

    uint64_t name_len = 0, data_len = 0;
    memcpy(&name_len, payload + 16, 8);
    memcpy(&data_len, payload + 24, 8);

    if (name_len < 2 || name_len > 4) return AUTHORITY_UNKNOWN;

    size_t name_bytes = (size_t)name_len * sizeof(WCHAR);
    if (32 + name_bytes > event_size || 32 + name_bytes + data_len != event_size) return AUTHORITY_UNKNOWN;

    const uint8_t* name_ptr = payload + 32;
    if (match_unicode_name(name_ptr, (size_t)name_len, L"dbx", 3)) {
        if (out_is_dbx_event) *out_is_dbx_event = TRUE;
        return AUTHORITY_OPTION_ROM_OR_OEM;
    }
    if (!match_unicode_name(name_ptr, (size_t)name_len, L"db", 2)) {
        return AUTHORITY_UNKNOWN;
    }

    if (data_len <= 16) return AUTHORITY_UNKNOWN;

    size_t cert_offset = 32 + name_bytes + 16;
    DWORD cert_size = (DWORD)(data_len - 16);

    PCCERT_CONTEXT p_cert = CertCreateCertificateContext(
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        payload + cert_offset,
        cert_size
    );

    if (!p_cert) {
        return AUTHORITY_OPTION_ROM_OR_OEM;
    }

    BYTE leaf_sha1[20] = { 0 };
    DWORD cb_leaf_sha1 = sizeof(leaf_sha1);

    if (CertGetCertificateContextProperty(p_cert, CERT_SHA1_HASH_PROP_ID, leaf_sha1, &cb_leaf_sha1) && cb_leaf_sha1 == 20) {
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
            CertFreeCertificateContext(p_cert);
            return AUTHORITY_UEFI_CA;
        }
        if (memcmp(leaf_sha1, uefi_ca_2023_sha1, 20) == 0) {
            if (out_is_2023_3p_bootloader_ca) *out_is_2023_3p_bootloader_ca = TRUE;
            CertFreeCertificateContext(p_cert);
            return AUTHORITY_UEFI_CA;
        }
        if (memcmp(leaf_sha1, oprom_ca_2023_sha1, 20) == 0) {
            CertFreeCertificateContext(p_cert);
            return AUTHORITY_UEFI_CA;
        }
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

                    char subj[256] = { 0 };
                    CertGetNameStringA(p_cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, subj, sizeof(subj));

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

BOOL detect_tpm_passthrough(PCCERT_CONTEXT ek_cert) {
    if (!ek_cert) return FALSE;

    uint32_t pcr7_windows_auth_count = 0;
    uint32_t pcr7_pre_windows_non_ms_authority_count = 0;
    pcr7_authority_type pcr7_last_authority = AUTHORITY_UNKNOWN;
    BOOL pcr7_last_is_ca_2023 = FALSE;
    BOOL pcr7_any_2011_cert = FALSE;
    BOOL pcr7_uefi_ca_2023_bootloader_seen = FALSE;
    BOOL pcr7_custom_x509_db_authority_seen = FALSE;

    BOOL pcr7_shim_seen = FALSE;
    BOOL pcr7_sbat_valid = FALSE;
    BOOL pcr7_moklist_single_cert = FALSE;
    BOOL pcr7_mok_tampered = FALSE;
    char pcr7_mok_subj[256] = { 0 };

    BOOL pcr7_separator_seen = FALSE;
    uint32_t pcr7_separator_count = 0;
    BOOL pcr7_invalid_sequence = FALSE;
    BOOL pcr7_authority_after_windows = FALSE;
    BOOL pcr7_secure_boot_enabled = FALSE;
    BOOL pcr7_secure_boot_disabled_seen = FALSE;
    BOOL pcr7_secure_boot_conflict = FALSE;
    BOOL pcr7_audit_mode_enabled = FALSE;
    BOOL pcr7_pk_valid = FALSE;
    BOOL pcr7_kek_valid = FALSE;
    BOOL pcr7_kek_has_ms = FALSE;
    BOOL pcr7_db_valid = FALSE;
    BOOL pcr7_db_has_ms_win = FALSE;
    BOOL pcr7_dbx_valid = FALSE;

    BOOL startup_locality_seen = FALSE;
    BOOL pcr0_extended_seen = FALSE;
    uint8_t startup_locality = 0;

    BOOL spec_has_sha1 = FALSE;
    BOOL spec_has_sha256 = FALSE;

    TBS_CONTEXT_PARAMS2 params = { 0 };
    TBS_HCONTEXT h_tbs_context = 0;
    UINT32 log_size = 0;
    BYTE* log_buffer = NULL;
    size_t offset = 0;

    uint8_t reconstructed_sha256[24][32] = { 0 };
    uint8_t reconstructed_sha256_loc0[24][32] = { 0 };
    uint8_t reconstructed_sha1[24][20] = { 0 };

    uint8_t pcr4_after_sep_sha1[20] = { 0 };
    BOOL pcr4_after_sep_sha1_valid = FALSE;
    BOOL pcr4_bsa_seen = FALSE;

    uint8_t pcr7_post_sep_sha1[64][20] = { 0 };
    uint32_t pcr7_post_sep_sha1_count = 0;

    AlgSizeMap alg_to_size = { 0 };
    alg_to_size.count = 0;

    params.version = TBS_CONTEXT_VERSION_TWO;
    params.includeTpm20 = 1;

    if (Tbsi_Context_Create((PCTBS_CONTEXT_PARAMS)&params, &h_tbs_context) != TBS_SUCCESS) {
        printf("[-] Failed to establish TBS context.\n");
        return FALSE;
    }

    TBS_RESULT hr = Tbsi_Get_TCG_Log_Ex(TBS_TCGLOG_SRTM_CURRENT, NULL, &log_size);
    if ((hr != TBS_E_INSUFFICIENT_BUFFER && hr != TBS_SUCCESS) || log_size == 0 || log_size > 16 * 1024 * 1024) {
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    log_buffer = (BYTE*)malloc(log_size);
    if (!log_buffer) {
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    hr = Tbsi_Get_TCG_Log_Ex(TBS_TCGLOG_SRTM_CURRENT, log_buffer, &log_size);
    if (hr != TBS_SUCCESS || log_size == 0) {
        free(log_buffer);
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    alg_to_size.pairs[0].algId = TPM_ALG_SHA1; alg_to_size.pairs[0].digestSize = 20;
    alg_to_size.pairs[1].algId = TPM_ALG_SHA256; alg_to_size.pairs[1].digestSize = 32;
    alg_to_size.pairs[2].algId = TPM_ALG_SHA384; alg_to_size.pairs[2].digestSize = 48;
    alg_to_size.pairs[3].algId = TPM_ALG_SHA512; alg_to_size.pairs[3].digestSize = 64;
    alg_to_size.count = 4;

    if (log_size >= sizeof(TCG_PCR_EVENT_HEADER)) {
        TCG_PCR_EVENT_HEADER first_header;
        memcpy(&first_header, log_buffer, sizeof(TCG_PCR_EVENT_HEADER));
        offset += sizeof(TCG_PCR_EVENT_HEADER);

        if (first_header.EventSize <= log_size - offset) {
            const uint8_t* first_event_data = log_buffer + offset;
            offset += first_header.EventSize;

            if (match_et(first_header.EventType, TCG_ET_NO_ACTION) && first_header.EventSize >= 28) {
                if (memcmp(first_event_data, "Spec ID Event03", 15) == 0) {
                    uint32_t num_algs = 0;
                    memcpy(&num_algs, first_event_data + 24, sizeof(num_algs));
                    uint32_t alg_offset = 28;
                    for (uint32_t j = 0; j < num_algs; ++j) {
                        if (first_header.EventSize - alg_offset < 4) break;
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
    }

    if (!spec_has_sha256) {
        free(log_buffer);
        printf("[-] Attestation rejected: TCG2 Spec ID Event03 missing active SHA-256 bank.\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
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
            if (pcr_index == 0 && event_size == 17 && memcmp(payload, "StartupLocality\0", 16) == 0) {
                uint8_t loc = payload[16];
                if (!startup_locality_seen && !pcr0_extended_seen && loc <= 4) {
                    startup_locality_seen = TRUE;
                    startup_locality = loc;
                    reconstructed_sha256[0][31] = loc;
                    reconstructed_sha1[0][19] = loc;
                }
            }
            continue;
        }

        if (pcr_index >= 24) continue;

        if (!has_sha256_digest) {
            printf("[!] TCG Log parse error: event (PCR %u, type 0x%08X) lacks SHA-256 digest.\n", pcr_index, event_type);
            log_format_valid = FALSE;
            break;
        }

        if (pcr_index == 0) pcr0_extended_seen = TRUE;

        if (pcr_index == 7) {
            BOOL digest_matches = FALSE;
            if (match_et(event_type, TCG_ET_EFI_VARIABLE_DRIVER_CONFIG) || match_et(event_type, TCG_ET_SEPARATOR)) {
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
                        if (32 + name_bytes + data_len == event_size) {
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
                digest_matches = TRUE;
            }

            if (!digest_matches) {
                printf("[!] PCR 7 error: event (type 0x%08X, size %u) SHA-256 digest mismatch.\n", event_type, event_size);
                pcr7_invalid_sequence = TRUE;
            }

            if (match_et(event_type, TCG_ET_SEPARATOR)) {
                if (event_size == 4) {
                    uint32_t sep_val = 0;
                    memcpy(&sep_val, payload, 4);
                    if (sep_val == 0xFFFFFFFFU) {
                        printf("[!] PCR 7 error: error separator (0xFFFFFFFF).\n");
                        pcr7_invalid_sequence = TRUE;
                    }
                }
                pcr7_separator_count++;
                pcr7_separator_seen = TRUE;
                if (pcr7_separator_count > 2) {
                    printf("[!] PCR 7 error: excessive separators (%u).\n", pcr7_separator_count);
                    pcr7_invalid_sequence = TRUE;
                }
            }
            else if (match_et(event_type, TCG_ET_EFI_VARIABLE_DRIVER_CONFIG)) {
                BOOL is_sb = FALSE, is_enabled = FALSE, is_audit = FALSE, audit_on = FALSE;
                BOOL is_pk = FALSE, is_kek = FALSE, has_ms_kek = FALSE;
                BOOL is_db = FALSE, has_ms_db = FALSE, has_2011 = FALSE, is_shim_var = FALSE;

                if (!check_pcr7_variable_event(payload, event_size,
                    &is_sb, &is_enabled, &is_audit, &audit_on,
                    &is_pk, &is_kek, &has_ms_kek,
                    &is_db, &has_ms_db, &has_2011, &is_shim_var)) {
                    printf("[!] PCR 7 error: malformed EFI_VARIABLE_DRIVER_CONFIG event (size %u).\n", event_size);
                    pcr7_invalid_sequence = TRUE;
                }
                if (is_shim_var) {
                    pcr7_shim_seen = TRUE;
                    inspect_shim_authority_variable(payload, event_size,
                        &pcr7_sbat_valid, &pcr7_moklist_single_cert, &pcr7_mok_tampered,
                        pcr7_mok_subj, sizeof(pcr7_mok_subj));
                }
                if (is_audit && audit_on) pcr7_audit_mode_enabled = TRUE;
                if (is_pk) pcr7_pk_valid = TRUE;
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
                if (!parse_pcr7_dbx(payload, event_size, &dbx_status)) {
                    printf("[!] PCR 7 error: malformed dbx EFI_SIGNATURE_LIST (size %u).\n", event_size);
                    pcr7_invalid_sequence = TRUE;
                }
                if (dbx_status) {
                    pcr7_dbx_valid = TRUE;
                }
            }
            else if (match_et(event_type, TCG_ET_EFI_VARIABLE_AUTHORITY)) {
                if (event_size >= 16 && is_shim_guid(payload)) {
                    pcr7_shim_seen = TRUE;
                    inspect_shim_authority_variable(payload, event_size,
                        &pcr7_sbat_valid, &pcr7_moklist_single_cert, &pcr7_mok_tampered,
                        pcr7_mok_subj, sizeof(pcr7_mok_subj));
                    if (pcr7_windows_auth_count > 0) {
                        pcr7_authority_after_windows = TRUE;
                    }
                }
                else {
                    BOOL is_ca_2023 = FALSE, is_2011 = FALSE, is_2023_3p_bl = FALSE, is_custom_x509 = FALSE, is_dbx = FALSE;
                    pcr7_authority_type auth = classify_pcr7_authority(
                        payload, event_size, &is_ca_2023, &is_2011, &is_2023_3p_bl, &is_custom_x509, &is_dbx);

                    if (!is_dbx && auth != AUTHORITY_UNKNOWN) {
                        pcr7_last_authority = auth;
                        pcr7_last_is_ca_2023 = is_ca_2023;
                        if (is_2011) pcr7_any_2011_cert = TRUE;
                        if (is_2023_3p_bl) pcr7_uefi_ca_2023_bootloader_seen = TRUE;
                        if (is_custom_x509) pcr7_custom_x509_db_authority_seen = TRUE;

                        if (auth == AUTHORITY_WINDOWS_PRODUCTION_PCA) {
                            pcr7_windows_auth_count++;
                        }
                        else {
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

        if (has_sha256_digest) {
            uint8_t concat[64];
            memcpy(concat, reconstructed_sha256[pcr_index], 32);
            memcpy(concat + 32, current_sha256_digest, 32);
            calculate_sha256(concat, 64, reconstructed_sha256[pcr_index]);

            memcpy(concat, reconstructed_sha256_loc0[pcr_index], 32);
            memcpy(concat + 32, current_sha256_digest, 32);
            calculate_sha256(concat, 64, reconstructed_sha256_loc0[pcr_index]);
        }
        if (has_sha1_digest) {
            uint8_t concat1[40];
            memcpy(concat1, reconstructed_sha1[pcr_index], 20);
            memcpy(concat1 + 20, current_sha1_digest, 20);
            calculate_sha1(concat1, 40, reconstructed_sha1[pcr_index]);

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

    if (!log_format_valid || pcr7_invalid_sequence) {
        printf("[-] Attestation rejected: Malformed TCG Event Log or invalid PCR 7 sequence.\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    if (!pcr7_secure_boot_enabled || pcr7_secure_boot_disabled_seen || pcr7_secure_boot_conflict || pcr7_audit_mode_enabled) {
        printf("[-] Attestation rejected: Secure Boot is disabled, in AuditMode, or modified in PCR 7.\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    if (!pcr7_pk_valid || !pcr7_kek_valid || !pcr7_kek_has_ms || !pcr7_db_valid || !pcr7_db_has_ms_win || !pcr7_dbx_valid) {
        printf("[-] Attestation rejected: Missing official Microsoft KEK/db or invalid PK/dbx Secure Boot state in PCR 7.\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    BOOL clean_shim_dualboot = (pcr7_shim_seen && !pcr7_mok_tampered && pcr7_sbat_valid && pcr7_moklist_single_cert);
    if (pcr7_shim_seen && !clean_shim_dualboot) {
        printf("[-] Attestation rejected: Tampered or non-standard shim/MOK configuration detected in PCR 7.\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    if (pcr7_uefi_ca_2023_bootloader_seen && !clean_shim_dualboot) {
        printf("[-] Attestation rejected: 3rd-party OS bootloader authority (Microsoft UEFI CA 2023) without clean dual-boot shim detected in PCR 7.\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    if (pcr7_custom_x509_db_authority_seen) {
        printf("[-] Attestation rejected: Non-Microsoft / custom-enrolled X.509 db authority executed in PCR 7.\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    uint32_t max_pre_windows_auth = clean_shim_dualboot ? 2 : 1;
    if (pcr7_pre_windows_non_ms_authority_count > max_pre_windows_auth) {
        printf("[-] Attestation rejected: Multiple pre-Windows authorities detected in PCR 7.\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    if (pcr7_authority_after_windows) {
        printf("[-] Attestation rejected: Unauthorized authority observed after Windows Boot Manager in PCR 7.\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    if (pcr7_windows_auth_count == 0 || pcr7_last_authority != AUTHORITY_WINDOWS_PRODUCTION_PCA) {
        printf("[-] Attestation rejected: Terminal Windows Boot Manager authority missing or invalid in PCR 7.\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    if (!pcr7_separator_seen || pcr7_separator_count < 1 || pcr7_separator_count > 2) {
        printf("[-] Attestation rejected: Invalid PCR 7 separator count or separator missing.\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    if (clean_shim_dualboot) {
        printf("[!] Notice: Dual-boot shim/GRUB chain detected in PCR 7 (SbatLevel valid, MokListRT has 1 cert: '%s', no custom MOK entries).\n",
            pcr7_mok_subj[0] ? pcr7_mok_subj : "unknown");
    }

    if (!pcr7_last_is_ca_2023 || pcr7_any_2011_cert) {
        printf("[!] Warning: System is using legacy 2011 Secure Boot certificates instead of 2023 certificates; bypasses using vulnerable bootloaders might be possible.\n");
    }

    TPM_QUOTE_VERIFICATION_RESULT quote_res = { 0 };
    if (!tpm_quote_and_read_pcrs_0_7(h_tbs_context, ek_cert, &quote_res)) {
        printf("[-] Attestation rejected: Failed to generate or verify dual-bank hardware TPM Quote.\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    if (quote_res.sha1RefusedInQuote) {
        printf("[-] Attestation rejected: TPM refused or omitted SHA-1 bank in TPM2_Quote while SHA-1 PCRs are allocated/readable (possible TCG_1_2 / InsecureBoot bypass).\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    if (!quote_res.quoteSignatureValid || !quote_res.quoteMatchesHardwarePcrs || !quote_res.sha256Quoted || !quote_res.hwSha256Valid[7]) {
        printf("[-] Attestation rejected: Signed TPM Quote failed cryptographic verification against hardware PCRs.\n");
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    if (!spec_has_sha1 && quote_res.sha1ReadableViaPcrRead) {
        for (int p = 0; p <= 7; p++) {
            if (quote_res.hwSha1Valid[p] && !is_sha1_pcr_trivial_or_capped(quote_res.hwSha1[p], p)) {
                printf("[-] Attestation rejected: Hardware TPM SHA-1 PCR %d contains non-trivial boot measurements while TCG2 event log omits SHA-1 (TCG_1_2 / InsecureBoot bypass detected).\n", p);
                print_hex_bytes("    Hardware SHA-1: ", quote_res.hwSha1[p], 20);
                Tbsip_Context_Close(h_tbs_context);
                return FALSE;
            }
        }
    }

    if (memcmp(quote_res.hwSha256[7], reconstructed_sha256[7], 32) != 0) {
        printf("[-] Attestation rejected: Hardware SHA-256 PCR 7 does NOT match TCG Event Log PCR 7 (spoofed or stale TCG log).\n");
        print_hex_bytes("    Hardware PCR 7: ", quote_res.hwSha256[7], 32);
        print_hex_bytes("    TCG Log  PCR 7: ", reconstructed_sha256[7], 32);
        Tbsip_Context_Close(h_tbs_context);
        return FALSE;
    }

    if (spec_has_sha1) {
        BOOL pcr4_sha256_matches = (quote_res.hwSha256Valid[4] &&
            memcmp(quote_res.hwSha256[4], reconstructed_sha256[4], 32) == 0);
        BOOL pcr4_sha1_matches = (quote_res.hwSha1Valid[4] &&
            memcmp(quote_res.hwSha1[4], reconstructed_sha1[4], 20) == 0);
        BOOL pcr4_at_sep_sha1 = (quote_res.hwSha1Valid[4] && pcr4_after_sep_sha1_valid &&
            memcmp(quote_res.hwSha1[4], pcr4_after_sep_sha1, 20) == 0);
        BOOL pcr4_sha1_trivial = (quote_res.hwSha1Valid[4] &&
            is_sha1_pcr_trivial_or_capped(quote_res.hwSha1[4], 4));

        BOOL pcr7_sha1_matches = (!quote_res.hwSha1Valid[7] ||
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
                printf("[-] Attestation rejected: Cross-bank contradiction in PCR 7 (SHA-256 matches TCG log, SHA-1 diverges — InsecureBoot bypass detected).\n");
                print_hex_bytes("    Hardware SHA-1 PCR 7: ", quote_res.hwSha1[7], 20);
                print_hex_bytes("    TCG Log  SHA-1 PCR 7: ", reconstructed_sha1[7], 20);
                if (quote_res.hwSha1Valid[4]) {
                    print_hex_bytes("    Hardware SHA-1 PCR 4: ", quote_res.hwSha1[4], 20);
                    print_hex_bytes("    TCG Log  SHA-1 PCR 4: ", reconstructed_sha1[4], 20);
                }
                Tbsip_Context_Close(h_tbs_context);
                return FALSE;
            }
        }

        if (pcr4_sha256_matches && quote_res.hwSha1Valid[4] && !pcr4_sha1_matches) {
            BOOL benign_pcr4_sha1_disabled = (pcr4_sha1_trivial && (!quote_res.hwSha1Valid[7] || pcr7_sha1_trivial));
            BOOL benign_pcr4_stopped_post_sep = (pcr4_at_sep_sha1 && (pcr7_sha1_matches || pcr7_post_sep_matched));
            if (!benign_pcr4_sha1_disabled && !benign_pcr4_stopped_post_sep) {
                printf("[-] Attestation rejected: Cross-bank contradiction in PCR 4 (SHA-256 matches TCG log, SHA-1 diverges — InsecureBoot bypass detected).\n");
                print_hex_bytes("    Hardware SHA-1 PCR 4: ", quote_res.hwSha1[4], 20);
                print_hex_bytes("    TCG Log  SHA-1 PCR 4: ", reconstructed_sha1[4], 20);
                Tbsip_Context_Close(h_tbs_context);
                return FALSE;
            }
        }
    }

    if (startup_locality > 0 && quote_res.hwSha256Valid[0]) {
        if (memcmp(quote_res.hwSha256[0], reconstructed_sha256[0], 32) != 0 &&
            memcmp(quote_res.hwSha256[0], reconstructed_sha256_loc0[0], 32) == 0) {
            printf("[-] Attestation rejected: PCR 0 matches Locality 0 replay of a StartupLocality=%u log (TPM2_PCR_Extend spoof detected).\n", startup_locality);
            Tbsip_Context_Close(h_tbs_context);
            return FALSE;
        }
    }

    for (int p = 0; p <= 6; p++) {
        if (quote_res.hwSha256Valid[p] && memcmp(quote_res.hwSha256[p], reconstructed_sha256[p], 32) != 0) {
            printf("[!] Warning: Hardware SHA-256 PCR %d does NOT match TCG event log (non-fatal).\n", p);
        }
        if (spec_has_sha1 && quote_res.hwSha1Valid[p] && memcmp(quote_res.hwSha1[p], reconstructed_sha1[p], 20) != 0) {
            printf("[!] Warning: Hardware SHA-1 PCR %d does NOT match TCG event log (non-fatal).\n", p);
        }
    }

    Tbsip_Context_Close(h_tbs_context);
    return TRUE;
}