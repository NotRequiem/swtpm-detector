#include "tpm.h"

#ifndef TPM_ALG_RSAES
#define TPM_ALG_RSAES 0x0015
#endif

static void init_builder(buf_builder* b, BYTE* buf, UINT32 cap) {
    if (!b) return;
    b->buf = buf;
    b->capacity = cap;
    b->write_pos = 0;
}

static void write_8(buf_builder* b, BYTE val) {
    if (b && b->buf && b->write_pos < b->capacity) b->buf[b->write_pos++] = val;
}

static void write_16(buf_builder* b, UINT16 val) {
    if (b && b->buf && b->capacity >= b->write_pos && b->capacity - b->write_pos >= 2) {
        b->buf[b->write_pos++] = (val >> 8) & 0xFF;
        b->buf[b->write_pos++] = val & 0xFF;
    }
}

static void write_32(buf_builder* b, UINT32 val) {
    if (b && b->buf && b->capacity >= b->write_pos && b->capacity - b->write_pos >= 4) {
        b->buf[b->write_pos++] = (val >> 24) & 0xFF;
        b->buf[b->write_pos++] = (val >> 16) & 0xFF;
        b->buf[b->write_pos++] = (val >> 8) & 0xFF;
        b->buf[b->write_pos++] = val & 0xFF;
    }
}

static void write_buf(buf_builder* b, const BYTE* src, UINT32 len) {
    if (b && b->buf && src && len > 0 && b->capacity >= b->write_pos && b->capacity - b->write_pos >= len) {
        memcpy(b->buf + b->write_pos, src, len);
        b->write_pos += len;
    }
}

static void write_2b(buf_builder* b, const BYTE* src, UINT16 len) {
    write_16(b, len);
    if (len > 0 && src) {
        write_buf(b, src, len);
    }
}

static void patch_32(BYTE* buf, UINT32 offset, UINT32 val) {
    if (!buf) return;
    buf[offset] = (val >> 24) & 0xFF;
    buf[offset + 1] = (val >> 16) & 0xFF;
    buf[offset + 2] = (val >> 8) & 0xFF;
    buf[offset + 3] = val & 0xFF;
}

static void init_parser(buf_parser* p, const BYTE* buf, UINT32 size) {
    if (!p) return;
    p->buf = buf;
    p->size = size;
    p->read_pos = 0;
}

static BYTE read_8(buf_parser* p) {
    return (p && p->buf && p->read_pos < p->size) ? p->buf[p->read_pos++] : 0;
}

static UINT16 read_16(buf_parser* p) {
    if (p && p->buf && p->size >= p->read_pos && p->size - p->read_pos >= 2) {
        UINT16 val = ((UINT16)p->buf[p->read_pos] << 8) | (UINT16)p->buf[p->read_pos + 1];
        p->read_pos += 2;
        return val;
    }
    return 0;
}

static UINT32 read_32(buf_parser* p) {
    if (p && p->buf && p->size >= p->read_pos && p->size - p->read_pos >= 4) {
        UINT32 val = ((UINT32)p->buf[p->read_pos] << 24) |
            ((UINT32)p->buf[p->read_pos + 1] << 16) |
            ((UINT32)p->buf[p->read_pos + 2] << 8) |
            ((UINT32)p->buf[p->read_pos + 3]);
        p->read_pos += 4;
        return val;
    }
    return 0;
}

static UINT64 read_64(buf_parser* p) {
    if (p && p->buf && p->size >= p->read_pos && p->size - p->read_pos >= 8) {
        UINT64 val = ((UINT64)p->buf[p->read_pos] << 56) |
            ((UINT64)p->buf[p->read_pos + 1] << 48) |
            ((UINT64)p->buf[p->read_pos + 2] << 40) |
            ((UINT64)p->buf[p->read_pos + 3] << 32) |
            ((UINT64)p->buf[p->read_pos + 4] << 24) |
            ((UINT64)p->buf[p->read_pos + 5] << 16) |
            ((UINT64)p->buf[p->read_pos + 6] << 8) |
            ((UINT64)p->buf[p->read_pos + 7]);
        p->read_pos += 8;
        return val;
    }
    return 0;
}

static void read_buf(buf_parser* p, BYTE* dst, UINT32 len) {
    if (p && p->buf && dst && len > 0 && p->size >= p->read_pos && p->size - p->read_pos >= len) {
        memcpy(dst, p->buf + p->read_pos, len);
        p->read_pos += len;
    }
}

static UINT16 read_2b(buf_parser* p, BYTE* dst, UINT16 max_len) {
    if (!p || !dst || max_len == 0) return 0;
    UINT16 len = read_16(p);
    if (len == 0 || len > max_len || p->size - p->read_pos < len) return 0;
    read_buf(p, dst, len);
    return len;
}

static BOOL send_tpm_command(TBS_HCONTEXT h_tbs_context, const BYTE* cmd_buf, UINT32 cmd_size, BYTE* resp_buf, UINT32* resp_size) {
    if (!h_tbs_context || !cmd_buf || cmd_size == 0 || !resp_buf || !resp_size || *resp_size == 0) return FALSE;
    TBS_RESULT hr = Tbsip_Submit_Command(
        h_tbs_context,
        TBS_COMMAND_LOCALITY_ZERO,
        TBS_COMMAND_PRIORITY_NORMAL,
        cmd_buf,
        cmd_size,
        resp_buf,
        resp_size
    );
    return (hr == TBS_SUCCESS);
}

static BOOL tpm_read_public(TBS_HCONTEXT h_tbs_context, UINT32 handle, BYTE* out_name, UINT16* out_name_size, BYTE* out_qn, UINT16* out_qn_size) {
    if (!h_tbs_context || handle == 0 || !out_name || !out_name_size) return FALSE;
    *out_name_size = 0;
    if (out_qn_size) *out_qn_size = 0;

    BYTE cmd[128];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_NO_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_ReadPublic);
    write_32(&b, handle);
    patch_32(cmd, 2, b.write_pos);

    BYTE resp[4096];
    UINT32 resp_size = sizeof(resp);
    if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size)) return FALSE;
    if (resp_size < 10) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    read_16(&p); read_32(&p);
    if (read_32(&p) != 0) return FALSE;

    UINT16 out_public_size = read_16(&p);
    if (out_public_size == 0 || p.size - p.read_pos < out_public_size) return FALSE;
    p.read_pos += out_public_size;
    *out_name_size = read_2b(&p, out_name, 128);
    if (out_qn && out_qn_size) {
        *out_qn_size = read_2b(&p, out_qn, 128);
    }
    return (*out_name_size > 0);
}

static BOOL tpm_read_public_area(TBS_HCONTEXT h_tbs_context, UINT32 handle, BYTE** out_public, DWORD* out_public_size) {
    if (!h_tbs_context || handle == 0 || !out_public || !out_public_size) return FALSE;
    *out_public = NULL;
    *out_public_size = 0;

    BYTE cmd[128];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_NO_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_ReadPublic);
    write_32(&b, handle);
    patch_32(cmd, 2, b.write_pos);

    BYTE resp[4096];
    UINT32 resp_size = sizeof(resp);
    if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size)) return FALSE;
    if (resp_size < 10) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    read_16(&p); read_32(&p);
    if (read_32(&p) != 0) return FALSE;

    UINT32 start_off = p.read_pos;
    UINT16 pub_size = read_16(&p);
    if (pub_size == 0 || p.size - p.read_pos < pub_size) return FALSE;

    DWORD total_size = 2 + pub_size;
    BYTE* buf = (BYTE*)malloc(total_size);
    if (!buf) return FALSE;

    memcpy(buf, resp + start_off, total_size);
    *out_public = buf;
    *out_public_size = total_size;
    return TRUE;
}

static BOOL parse_tpm2b_public_rsa_ex(
    const BYTE* tpm2b,
    DWORD tpm2b_size,
    UINT16* out_name_alg,
    UINT16* out_sym_bits,
    UINT32* out_obj_attrs,
    UINT32* out_exponent,
    BYTE** out_modulus,
    UINT16* out_modulus_size)
{
    if (!tpm2b || tpm2b_size < 12 || !out_exponent || !out_modulus || !out_modulus_size) return FALSE;
    if (out_name_alg) *out_name_alg = 0;
    if (out_sym_bits) *out_sym_bits = 128;
    if (out_obj_attrs) *out_obj_attrs = 0;
    *out_exponent = 0;
    *out_modulus = NULL;
    *out_modulus_size = 0;

    buf_parser p;
    init_parser(&p, tpm2b, tpm2b_size);
    UINT16 size = read_16(&p);
    if (size == 0 || p.size - p.read_pos < size) return FALSE;
    UINT32 max_end = p.read_pos + size;

    if (read_16(&p) != TPM_ALG_RSA) return FALSE;

    UINT16 name_alg = read_16(&p);
    if (out_name_alg) *out_name_alg = name_alg;
    UINT32 obj_attrs = read_32(&p);
    if (out_obj_attrs) *out_obj_attrs = obj_attrs;
    UINT16 auth_policy_size = read_16(&p);
    if (p.size - p.read_pos < auth_policy_size || p.read_pos + auth_policy_size > max_end) return FALSE;
    p.read_pos += auth_policy_size;

    if (p.read_pos + 2 > max_end) return FALSE;
    UINT16 sym_alg = read_16(&p);
    if (sym_alg != TPM_ALG_NULL) {
        if (p.read_pos + 4 > max_end) return FALSE;
        UINT16 sym_bits = read_16(&p);
        read_16(&p);
        if (sym_alg == TPM_ALG_AES && out_sym_bits && (sym_bits == 128 || sym_bits == 256)) {
            *out_sym_bits = sym_bits;
        }
    }

    if (p.read_pos + 2 > max_end) return FALSE;
    UINT16 scheme_alg = read_16(&p);
    if (scheme_alg != TPM_ALG_NULL && scheme_alg != TPM_ALG_RSAES) {
        if (p.read_pos + 2 > max_end) return FALSE;
        read_16(&p);
    }

    if (p.read_pos + 6 > max_end) return FALSE;
    read_16(&p);
    UINT32 exponent = read_32(&p);
    if (exponent == 0) exponent = 65537;

    if (p.read_pos + 2 > max_end) return FALSE;
    UINT16 modulus_size = read_16(&p);
    if (modulus_size == 0 || p.read_pos + modulus_size != max_end) return FALSE;

    BYTE* modulus = (BYTE*)malloc(modulus_size);
    if (!modulus) return FALSE;
    read_buf(&p, modulus, modulus_size);

    *out_exponent = exponent;
    *out_modulus = modulus;
    *out_modulus_size = modulus_size;
    return TRUE;
}

static BOOL parse_tpm2b_public_rsa(const BYTE* tpm2b, DWORD tpm2b_size, UINT32* out_exponent, BYTE** out_modulus, UINT16* out_modulus_size) {
    return parse_tpm2b_public_rsa_ex(tpm2b, tpm2b_size, NULL, NULL, NULL, out_exponent, out_modulus, out_modulus_size);
}

static BOOL parse_tpm2b_public_ecc_ex(
    const BYTE* tpm2b,
    DWORD tpm2b_size,
    UINT16* out_name_alg,
    UINT16* out_sym_bits,
    UINT16* out_curve_id,
    BYTE** out_x,
    UINT16* out_x_size,
    BYTE** out_y,
    UINT16* out_y_size)
{
    if (!tpm2b || tpm2b_size < 12 || !out_curve_id || !out_x || !out_x_size || !out_y || !out_y_size) return FALSE;
    if (out_name_alg) *out_name_alg = 0;
    if (out_sym_bits) *out_sym_bits = 128;
    *out_curve_id = 0;
    *out_x = NULL;
    *out_x_size = 0;
    *out_y = NULL;
    *out_y_size = 0;

    buf_parser p;
    init_parser(&p, tpm2b, tpm2b_size);
    UINT16 size = read_16(&p);
    if (size == 0 || p.size - p.read_pos < size) return FALSE;
    UINT32 max_end = p.read_pos + size;

    if (read_16(&p) != TPM_ALG_ECC) return FALSE;

    UINT16 name_alg = read_16(&p);
    if (out_name_alg) *out_name_alg = name_alg;
    read_32(&p);
    UINT16 auth_policy_size = read_16(&p);
    if (p.size - p.read_pos < auth_policy_size || p.read_pos + auth_policy_size > max_end) return FALSE;
    p.read_pos += auth_policy_size;

    if (p.read_pos + 2 > max_end) return FALSE;
    UINT16 sym_alg = read_16(&p);
    if (sym_alg != TPM_ALG_NULL) {
        if (p.read_pos + 4 > max_end) return FALSE;
        UINT16 sym_bits = read_16(&p);
        read_16(&p);
        if (sym_alg == TPM_ALG_AES && out_sym_bits && (sym_bits == 128 || sym_bits == 256)) {
            *out_sym_bits = sym_bits;
        }
    }
    if (p.read_pos + 2 > max_end) return FALSE;
    if (read_16(&p) != TPM_ALG_NULL) {
        if (p.read_pos + 2 > max_end) return FALSE;
        read_16(&p);
    }

    if (p.read_pos + 4 > max_end) return FALSE;
    UINT16 curve_id = read_16(&p);
    if (read_16(&p) != TPM_ALG_NULL) {
        if (p.read_pos + 2 > max_end) return FALSE;
        read_16(&p);
    }

    UINT16 expected_coord_len = 0;
    if (curve_id == TPM_ECC_NIST_P256) expected_coord_len = 32;
    else if (curve_id == TPM_ECC_NIST_P384) expected_coord_len = 48;
    else if (curve_id == TPM_ECC_NIST_P521) expected_coord_len = 66;
    if (expected_coord_len == 0) return FALSE;

    if (p.read_pos + 2 > max_end) return FALSE;
    UINT16 raw_x_size = read_16(&p);
    if (raw_x_size == 0 || raw_x_size > expected_coord_len || p.read_pos + raw_x_size > max_end) return FALSE;
    BYTE* x = (BYTE*)calloc(1, expected_coord_len);
    if (!x) return FALSE;
    read_buf(&p, x + (expected_coord_len - raw_x_size), raw_x_size);

    if (p.read_pos + 2 > max_end) { free(x); return FALSE; }
    UINT16 raw_y_size = read_16(&p);
    if (raw_y_size == 0 || raw_y_size > expected_coord_len || p.read_pos + raw_y_size != max_end) { free(x); return FALSE; }
    BYTE* y = (BYTE*)calloc(1, expected_coord_len);
    if (!y) { free(x); return FALSE; }
    read_buf(&p, y + (expected_coord_len - raw_y_size), raw_y_size);

    *out_curve_id = curve_id;
    *out_x = x;
    *out_x_size = expected_coord_len;
    *out_y = y;
    *out_y_size = expected_coord_len;
    return TRUE;
}

static BOOL parse_tpm2b_public_ecc(const BYTE* tpm2b, DWORD tpm2b_size, UINT16* out_curve_id, BYTE** out_x, UINT16* out_x_size, BYTE** out_y, UINT16* out_y_size) {
    return parse_tpm2b_public_ecc_ex(tpm2b, tpm2b_size, NULL, NULL, out_curve_id, out_x, out_x_size, out_y, out_y_size);
}

static BYTE* rsa_to_bcrypt_blob(UINT32 exponent, const BYTE* modulus, UINT16 modulus_size, DWORD* out_blob_size) {
    if (!modulus || modulus_size == 0 || !out_blob_size) return NULL;
    *out_blob_size = 0;

    if (exponent == 0) exponent = 65537;

    BYTE exp_bytes[4] = { (BYTE)((exponent >> 24) & 0xFF), (BYTE)((exponent >> 16) & 0xFF), (BYTE)((exponent >> 8) & 0xFF), (BYTE)(exponent & 0xFF) };
    DWORD exp_start = 0;
    while (exp_start < 3 && exp_bytes[exp_start] == 0) exp_start++;
    DWORD exp_len = 4 - exp_start;

    DWORD total_size = (DWORD)sizeof(BCRYPT_RSAKEY_BLOB) + exp_len + modulus_size;
    BYTE* blob = (BYTE*)malloc(total_size);
    if (!blob) return NULL;

    BCRYPT_RSAKEY_BLOB* header = (BCRYPT_RSAKEY_BLOB*)blob;
    header->Magic = BCRYPT_RSAPUBLIC_MAGIC;
    header->BitLength = modulus_size * 8;
    header->cbPublicExp = exp_len;
    header->cbModulus = modulus_size;
    header->cbPrime1 = 0;
    header->cbPrime2 = 0;

    BYTE* dest = blob + sizeof(BCRYPT_RSAKEY_BLOB);
    memcpy(dest, exp_bytes + exp_start, exp_len);
    dest += exp_len;
    memcpy(dest, modulus, modulus_size);

    *out_blob_size = total_size;
    return blob;
}

static BYTE* ecc_to_bcrypt_blob(UINT16 curve_id, const BYTE* x, UINT16 x_size, const BYTE* y, UINT16 y_size, DWORD* out_blob_size) {
    if (!x || !y || !out_blob_size || x_size == 0 || y_size == 0 || x_size != y_size) return NULL;
    *out_blob_size = 0;

    DWORD magic = 0;
    if (curve_id == TPM_ECC_NIST_P256 && x_size == 32) magic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
    else if (curve_id == TPM_ECC_NIST_P384 && x_size == 48) magic = BCRYPT_ECDH_PUBLIC_P384_MAGIC;
    else if (curve_id == TPM_ECC_NIST_P521 && x_size == 66) magic = BCRYPT_ECDH_PUBLIC_P521_MAGIC;
    if (!magic) return NULL;

    DWORD total_size = (DWORD)sizeof(BCRYPT_ECCKEY_BLOB) + x_size + y_size;
    BYTE* blob = (BYTE*)malloc(total_size);
    if (!blob) return NULL;

    BCRYPT_ECCKEY_BLOB* header = (BCRYPT_ECCKEY_BLOB*)blob;
    header->dwMagic = magic;
    header->cbKey = x_size;

    BYTE* dest = blob + sizeof(BCRYPT_ECCKEY_BLOB);
    memcpy(dest, x, x_size);
    dest += x_size;
    memcpy(dest, y, y_size);

    *out_blob_size = total_size;
    return blob;
}

static BYTE* tpm_public_to_bcrypt_blob(const BYTE* tpm2b, DWORD tpm2b_size, DWORD* out_blob_size) {
    if (!tpm2b || tpm2b_size < 6 || !out_blob_size) return NULL;
    *out_blob_size = 0;

    UINT16 type = (UINT16)((tpm2b[2] << 8) | tpm2b[3]);
    if (type == TPM_ALG_RSA) {
        UINT32 exponent = 0;
        BYTE* modulus = NULL;
        UINT16 modulus_size = 0;
        if (parse_tpm2b_public_rsa(tpm2b, tpm2b_size, &exponent, &modulus, &modulus_size)) {
            BYTE* blob = rsa_to_bcrypt_blob(exponent, modulus, modulus_size, out_blob_size);
            free(modulus);
            return blob;
        }
    }
    else if (type == TPM_ALG_ECC) {
        UINT16 curve_id = 0;
        BYTE* x = NULL, * y = NULL;
        UINT16 x_size = 0, y_size = 0;
        if (parse_tpm2b_public_ecc(tpm2b, tpm2b_size, &curve_id, &x, &x_size, &y, &y_size)) {
            BYTE* blob = ecc_to_bcrypt_blob(curve_id, x, x_size, y, y_size, out_blob_size);
            free(x);
            free(y);
            return blob;
        }
    }
    return NULL;
}

static BOOL tpm_nv_read_public_ex(TBS_HCONTEXT h_tbs_context, UINT32 nv_index, UINT16* out_data_size, UINT32* out_attributes) {
    if (!h_tbs_context || !out_data_size) return FALSE;
    *out_data_size = 0;
    if (out_attributes) *out_attributes = 0;

    BYTE cmd[128];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_NO_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_NV_ReadPublic);
    write_32(&b, nv_index);
    patch_32(cmd, 2, b.write_pos);

    BYTE resp[4096];
    UINT32 resp_size = sizeof(resp);
    if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size)) return FALSE;
    if (resp_size < 10) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    read_16(&p); read_32(&p);
    if (read_32(&p) != 0) return FALSE;
    if (read_16(&p) == 0) return FALSE;

    read_32(&p); read_16(&p);
    UINT32 attrs = read_32(&p);
    if (out_attributes) *out_attributes = attrs;
    UINT16 auth_policy_size = read_16(&p);
    if (p.size - p.read_pos < (UINT32)auth_policy_size + 2) return FALSE;
    p.read_pos += auth_policy_size;
    *out_data_size = read_16(&p);
    return TRUE;
}

static BOOL tpm_nv_read_ex(TBS_HCONTEXT h_tbs_context, UINT32 auth_handle, UINT32 nv_index, UINT16 size, UINT16 offset, BYTE* out_data, UINT16* out_size, UINT32* out_rc) {
    if (out_rc) *out_rc = 0xFFFFFFFF;
    if (!h_tbs_context || !out_data || !out_size || size == 0) return FALSE;
    *out_size = 0;

    BYTE cmd[256];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_NV_Read);
    write_32(&b, auth_handle);
    write_32(&b, nv_index);

    write_32(&b, 9);
    write_32(&b, TPM_RS_PW);
    write_16(&b, 0); write_8(&b, 0); write_16(&b, 0);

    write_16(&b, size);
    write_16(&b, offset);
    patch_32(cmd, 2, b.write_pos);

    BYTE resp[2048];
    UINT32 resp_size = sizeof(resp);
    if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size)) return FALSE;
    if (resp_size < 10) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    UINT16 tag = read_16(&p);
    read_32(&p);
    UINT32 rc = read_32(&p);
    if (out_rc) *out_rc = rc;
    if (rc != 0) return FALSE;
    if (tag == TPM_ST_SESSIONS) read_32(&p);

    *out_size = read_2b(&p, out_data, size);
    return (*out_size > 0);
}

static BYTE* tpm_read_full_nv_index(TBS_HCONTEXT h_tbs_context, UINT32 nv_index, DWORD* out_total_size, BOOL* io_owner_bad_auth) {
    if (!h_tbs_context || !out_total_size) return NULL;
    *out_total_size = 0;

    UINT16 data_size = 0;
    UINT32 nv_attrs = 0;
    if (!tpm_nv_read_public_ex(h_tbs_context, nv_index, &data_size, &nv_attrs) || data_size == 0 || data_size > 16384) {
        return NULL;
    }

    BYTE* cert_buf = (BYTE*)malloc(data_size);
    if (!cert_buf) return NULL;

    UINT32 auth_candidates[4] = { 0 };
    int cand_count = 0;

    if (nv_attrs & 0x00020000U) auth_candidates[cand_count++] = nv_index;
    if ((nv_attrs & 0x00040000U) && (!io_owner_bad_auth || !*io_owner_bad_auth)) auth_candidates[cand_count++] = TPM_RH_OWNER;
    if (nv_attrs & 0x00010000U) auth_candidates[cand_count++] = TPM_RH_PLATFORM;
    if (cand_count == 0) {
        auth_candidates[cand_count++] = nv_index;
        if (!io_owner_bad_auth || !*io_owner_bad_auth) auth_candidates[cand_count++] = TPM_RH_OWNER;
    }

    UINT32 active_auth = 0;
    BOOL auth_found = FALSE;

    UINT16 test_len = 0;
    BYTE test_chunk[32];
    UINT16 test_read = (data_size < 32) ? data_size : 32;

    for (int a = 0; a < cand_count; a++) {
        UINT32 rc = 0;
        if (tpm_nv_read_ex(h_tbs_context, auth_candidates[a], nv_index, test_read, 0, test_chunk, &test_len, &rc) && test_len > 0) {
            active_auth = auth_candidates[a];
            auth_found = TRUE;
            break;
        }
        if (auth_candidates[a] == TPM_RH_OWNER && io_owner_bad_auth &&
            ((rc & 0xFF) == 0x22 || (rc & 0xFF) == 0x2E)) {
            *io_owner_bad_auth = TRUE;
        }
    }

    if (!auth_found) {
        free(cert_buf);
        return NULL;
    }

    UINT16 bytes_read = 0;
    UINT16 chunk_size = 256;

    while (bytes_read < data_size) {
        UINT16 to_read = data_size - bytes_read;
        if (to_read > chunk_size) to_read = chunk_size;

        BYTE chunk[256];
        UINT16 read_len = 0;
        UINT32 rc = 0;
        if (!tpm_nv_read_ex(h_tbs_context, active_auth, nv_index, to_read, bytes_read, chunk, &read_len, &rc) ||
            read_len == 0 || read_len > to_read) {
            free(cert_buf);
            return NULL;
        }
        memcpy(cert_buf + bytes_read, chunk, read_len);
        bytes_read += read_len;
    }

    *out_total_size = data_size;
    return cert_buf;
}

void add_all_certs_from_buffer(HCERTSTORE h_store, const BYTE* data, DWORD size) {
    if (!h_store || !data || size == 0) return;

    CRYPT_DATA_BLOB blob = { size, (BYTE*)data };
    DWORD dwEncoding = 0, dwContentType = 0, dwFormatType = 0;
    HCERTSTORE hMsgStore = NULL;
    const void* pvContext = NULL;

    if (CryptQueryObject(
        CERT_QUERY_OBJECT_BLOB,
        &blob,
        CERT_QUERY_CONTENT_FLAG_CERT | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED |
        CERT_QUERY_CONTENT_FLAG_PKCS7_UNSIGNED | CERT_QUERY_CONTENT_FLAG_SERIALIZED_STORE,
        CERT_QUERY_FORMAT_FLAG_ALL,
        0,
        &dwEncoding,
        &dwContentType,
        &dwFormatType,
        &hMsgStore,
        NULL,
        &pvContext))
    {
        if (pvContext && dwContentType == CERT_QUERY_CONTENT_CERT) {
            CertAddCertificateContextToStore(h_store, (PCCERT_CONTEXT)pvContext, CERT_STORE_ADD_USE_EXISTING, NULL);
            CertFreeCertificateContext((PCCERT_CONTEXT)pvContext);
        }
        if (hMsgStore) {
            PCCERT_CONTEXT pEnum = NULL;
            while ((pEnum = CertEnumCertificatesInStore(hMsgStore, pEnum)) != NULL) {
                CertAddCertificateContextToStore(h_store, pEnum, CERT_STORE_ADD_USE_EXISTING, NULL);
            }
            CertCloseStore(hMsgStore, 0);
        }
    }

    if (size <= 2 * 1024 * 1024) {
        const char* pem_begin = "-----BEGIN CERTIFICATE-----";
        const char* pem_end = "-----END CERTIFICATE-----";
        DWORD pos = 0;
        while (pos + 27 < size) {
            const BYTE* found_start = NULL;
            for (DWORD k = pos; k + 27 <= size; k++) {
                if (data[k] == '-' && memcmp(data + k, pem_begin, 27) == 0) {
                    found_start = data + k;
                    break;
                }
            }
            if (!found_start) break;

            DWORD start_idx = (DWORD)(found_start - data);
            const BYTE* found_end = NULL;
            for (DWORD k = start_idx + 27; k + 25 <= size; k++) {
                if (data[k] == '-' && memcmp(data + k, pem_end, 25) == 0) {
                    found_end = data + k + 25;
                    break;
                }
            }
            if (!found_end) break;

            DWORD block_len = (DWORD)(found_end - found_start);
            DWORD der_len = 0;
            if (CryptStringToBinaryA((LPCSTR)found_start, block_len, CRYPT_STRING_BASE64HEADER, NULL, &der_len, NULL, NULL) && der_len > 0) {
                BYTE* der = (BYTE*)malloc(der_len);
                if (der) {
                    if (CryptStringToBinaryA((LPCSTR)found_start, block_len, CRYPT_STRING_BASE64HEADER, der, &der_len, NULL, NULL)) {
                        PCCERT_CONTEXT ctx = CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, der, der_len);
                        if (ctx) {
                            CertAddCertificateContextToStore(h_store, ctx, CERT_STORE_ADD_USE_EXISTING, NULL);
                            CertFreeCertificateContext(ctx);
                        }
                    }
                    free(der);
                }
            }
            pos = (DWORD)(found_end - data);
        }
    }

    DWORD offset = 0;
    while (offset + 4 < size) {
        if (data[offset] != 0x30) {
            offset++;
            continue;
        }

        PCCERT_CONTEXT ctx = CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, data + offset, size - offset);
        if (ctx) {
            CertAddCertificateContextToStore(h_store, ctx, CERT_STORE_ADD_USE_EXISTING, NULL);
            DWORD encoded_len = ctx->cbCertEncoded;
            CertFreeCertificateContext(ctx);
            if (encoded_len == 0) break;
            offset += encoded_len;
        }
        else {
            offset++;
        }
    }
}

static BOOL tpm_enumerate_nv_handles(TBS_HCONTEXT h_tbs_context, UINT32 start_handle, UINT32* out_handles, UINT32* out_count) {
    if (!h_tbs_context || !out_handles || !out_count) return FALSE;
    *out_count = 0;

    BYTE cmd[128];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_NO_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_GetCapability);
    write_32(&b, TPM_CAP_HANDLES);
    write_32(&b, start_handle);
    write_32(&b, 64);
    patch_32(cmd, 2, b.write_pos);

    BYTE resp[4096];
    UINT32 resp_size = sizeof(resp);
    if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size)) return FALSE;
    if (resp_size < 10) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    read_16(&p); read_32(&p);
    if (read_32(&p) != 0) return FALSE;

    read_8(&p);
    if (read_32(&p) != TPM_CAP_HANDLES) return FALSE;

    UINT32 count = read_32(&p);
    if (count > 64) count = 64;
    if (p.size - p.read_pos < count * 4) return FALSE;
    *out_count = count;

    for (UINT32 i = 0; i < count; i++) {
        out_handles[i] = read_32(&p);
    }
    return TRUE;
}

static BOOL is_non_cert_ek_nv_index(UINT32 nv_idx) {
    return (nv_idx == 0x01c00003 || nv_idx == 0x01c00004 ||
        nv_idx == 0x01c0000b || nv_idx == 0x01c0000c ||
        nv_idx == 0x01c00013 || nv_idx == 0x01c00015 ||
        nv_idx == 0x01c00017 || nv_idx == 0x01c00019 ||
        nv_idx == 0x01c0001b || nv_idx == 0x01c0001d);
}

BOOL get_ek_cert_store_from_nvram(HCERTSTORE* out_store) {
    if (!out_store) return FALSE;
    *out_store = NULL;

    HCERTSTORE h_store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (!h_store) return FALSE;

    TBS_CONTEXT_PARAMS2 params = { 0 };
    params.version = TBS_CONTEXT_VERSION_TWO;
    params.includeTpm12 = 0;
    params.includeTpm20 = 1;
    TBS_HCONTEXT h_tbs_context = 0;

    if (Tbsi_Context_Create((PCTBS_CONTEXT_PARAMS)&params, &h_tbs_context) != TBS_SUCCESS) {
        CertCloseStore(h_store, 0);
        return FALSE;
    }

    const UINT32 standard_indices[] = {
        0x01c00002, 0x01c0000a, 0x01c00012, 0x01c00014,
        0x01c00016, 0x01c00018, 0x01c0001a, 0x01c0001c,
        0x01c0001e, 0x01c00100, 0x01c00101, 0x01c00102,
        0x01c00103, 0x01c00104, 0x01c00105
    };

    BOOL owner_bad_auth = FALSE;

    for (size_t i = 0; i < sizeof(standard_indices) / sizeof(standard_indices[0]); i++) {
        DWORD cert_size = 0;
        BYTE* cert_bytes = tpm_read_full_nv_index(h_tbs_context, standard_indices[i], &cert_size, &owner_bad_auth);
        if (cert_bytes && cert_size > 0) {
            add_all_certs_from_buffer(h_store, cert_bytes, cert_size);
            free(cert_bytes);
        }
    }

    UINT32 dynamic_handles[64] = { 0 };
    UINT32 dyn_count = 0;
    if (tpm_enumerate_nv_handles(h_tbs_context, 0x01C00000, dynamic_handles, &dyn_count)) {
        for (UINT32 i = 0; i < dyn_count; i++) {
            if (dynamic_handles[i] >= 0x01C00000 && dynamic_handles[i] <= 0x01C001FF &&
                !is_non_cert_ek_nv_index(dynamic_handles[i])) {
                BOOL already = FALSE;
                for (size_t k = 0; k < sizeof(standard_indices) / sizeof(standard_indices[0]); k++) {
                    if (standard_indices[k] == dynamic_handles[i]) { already = TRUE; break; }
                }
                if (!already) {
                    DWORD cert_size = 0;
                    BYTE* cert_bytes = tpm_read_full_nv_index(h_tbs_context, dynamic_handles[i], &cert_size, &owner_bad_auth);
                    if (cert_bytes && cert_size > 0) {
                        add_all_certs_from_buffer(h_store, cert_bytes, cert_size);
                        free(cert_bytes);
                    }
                }
            }
        }
    }

    Tbsip_Context_Close(h_tbs_context);

    PCCERT_CONTEXT first = CertEnumCertificatesInStore(h_store, NULL);
    if (!first) {
        CertCloseStore(h_store, 0);
        return FALSE;
    }
    CertFreeCertificateContext(first);

    *out_store = h_store;
    return TRUE;
}

static BOOL tpm_start_auth_session(TBS_HCONTEXT h_tbs_context, UINT16 hash_alg, UINT32* out_session_handle) {
    if (!h_tbs_context || !out_session_handle) return FALSE;
    *out_session_handle = 0;

    BYTE cmd[256];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_NO_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_StartAuthSession);
    write_32(&b, TPM_RH_NULL);
    write_32(&b, TPM_RH_NULL);

    BYTE dummy_nonce[20] = { 0 };
    write_2b(&b, dummy_nonce, 20);
    write_16(&b, 0);
    write_8(&b, TPM_SE_POLICY);
    write_16(&b, TPM_ALG_NULL);
    write_16(&b, hash_alg);

    patch_32(cmd, 2, b.write_pos);

    BYTE resp[512];
    UINT32 resp_size = sizeof(resp);
    if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size)) return FALSE;
    if (resp_size < 14) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    read_16(&p); read_32(&p);
    if (read_32(&p) != 0) return FALSE;

    *out_session_handle = read_32(&p);
    return (*out_session_handle != 0);
}

static BOOL tpm_policy_secret(TBS_HCONTEXT h_tbs_context, UINT32 session_handle) {
    if (!h_tbs_context || session_handle == 0) return FALSE;

    BYTE cmd[256];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_PolicySecret);
    write_32(&b, TPM_RH_ENDORSEMENT);
    write_32(&b, session_handle);

    write_32(&b, 9);
    write_32(&b, TPM_RS_PW);
    write_16(&b, 0); write_8(&b, 0); write_16(&b, 0);

    write_16(&b, 0); write_16(&b, 0); write_16(&b, 0); write_32(&b, 0);
    patch_32(cmd, 2, b.write_pos);

    BYTE resp[512];
    UINT32 resp_size = sizeof(resp);
    if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size)) return FALSE;
    if (resp_size < 10) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    read_16(&p); read_32(&p);
    return (read_32(&p) == 0);
}

static void tpm_flush_context(TBS_HCONTEXT h_tbs_context, UINT32 handle) {
    if (!h_tbs_context || handle == 0) return;

    BYTE cmd[64];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_NO_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_FlushContext);
    write_32(&b, handle);
    patch_32(cmd, 2, b.write_pos);

    BYTE resp[64];
    UINT32 resp_size = sizeof(resp);
    send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size);
}

static BOOL tpm_create_primary_from_inpublic(TBS_HCONTEXT h_tbs_context, const BYTE* in_public, UINT16 in_public_size, UINT32* out_handle) {
    if (!h_tbs_context || !in_public || in_public_size == 0 || !out_handle) return FALSE;
    *out_handle = 0;

    BYTE cmd[2048];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));
    write_16(&b, TPM_ST_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_CreatePrimary);
    write_32(&b, TPM_RH_ENDORSEMENT);

    write_32(&b, 9);
    write_32(&b, TPM_RS_PW);
    write_16(&b, 0); write_8(&b, 0); write_16(&b, 0);

    write_16(&b, 4); write_16(&b, 0); write_16(&b, 0);
    write_2b(&b, in_public, in_public_size);
    write_16(&b, 0); write_32(&b, 0);
    patch_32(cmd, 2, b.write_pos);

    BYTE resp[4096];
    UINT32 resp_size = sizeof(resp);
    if (send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size) && resp_size >= 14) {
        buf_parser p;
        init_parser(&p, resp, resp_size);
        read_16(&p); read_32(&p);
        if (read_32(&p) == 0) {
            *out_handle = read_32(&p);
            if (*out_handle != 0) return TRUE;
        }
    }

    UINT32 policy_session = 0;
    if (!tpm_start_auth_session(h_tbs_context, TPM_ALG_SHA256, &policy_session)) return FALSE;
    if (!tpm_policy_secret(h_tbs_context, policy_session)) {
        tpm_flush_context(h_tbs_context, policy_session);
        return FALSE;
    }

    init_builder(&b, cmd, sizeof(cmd));
    write_16(&b, TPM_ST_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_CreatePrimary);
    write_32(&b, TPM_RH_ENDORSEMENT);

    write_32(&b, 9);
    write_32(&b, policy_session);
    write_16(&b, 0); write_8(&b, 0); write_16(&b, 0);

    write_16(&b, 4); write_16(&b, 0); write_16(&b, 0);
    write_2b(&b, in_public, in_public_size);
    write_16(&b, 0); write_32(&b, 0);
    patch_32(cmd, 2, b.write_pos);

    resp_size = sizeof(resp);
    BOOL ok = send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size);
    tpm_flush_context(h_tbs_context, policy_session);
    if (!ok || resp_size < 14) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    read_16(&p); read_32(&p);
    if (read_32(&p) != 0) return FALSE;

    *out_handle = read_32(&p);
    return (*out_handle != 0);
}

static BOOL tpm_create_primary_ak(TBS_HCONTEXT h_tbs_context, UINT32* out_ak_handle) {
    if (!h_tbs_context || !out_ak_handle) return FALSE;
    *out_ak_handle = 0;

    BYTE in_public[128];
    buf_builder pb;
    init_builder(&pb, in_public, sizeof(in_public));
    write_16(&pb, TPM_ALG_RSA);
    write_16(&pb, TPM_ALG_SHA256);
    write_32(&pb, 0x00050072);
    write_16(&pb, 0);
    write_16(&pb, TPM_ALG_NULL);
    write_16(&pb, TPM_ALG_RSASSA);
    write_16(&pb, TPM_ALG_SHA256);
    write_16(&pb, 2048);
    write_32(&pb, 0);
    write_16(&pb, 0);

    return tpm_create_primary_from_inpublic(h_tbs_context, in_public, (UINT16)pb.write_pos, out_ak_handle);
}

static void get_tcg_ek_policy_sha256(BYTE out[32]) {
    static const BYTE policy_a_256[32] = {
        0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8,
        0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
        0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64,
        0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA
    };
    memcpy(out, policy_a_256, 32);
}

static void compute_tcg_ek_policy_sha384(BYTE out[48]) {
    BYTE step1_in[48 + 4 + 4];
    memset(step1_in, 0, 48);
    patch_32(step1_in, 48, TPM_CC_PolicySecret);
    patch_32(step1_in, 52, TPM_RH_ENDORSEMENT);
    BYTE step1_digest[48] = { 0 };
    calculate_sha384(step1_in, sizeof(step1_in), step1_digest);
    calculate_sha384(step1_digest, 48, out);
}

static BOOL tpm_create_primary_ek_rsa_template(TBS_HCONTEXT h_tbs_context, UINT32 obj_attrs, UINT16 unique_size, UINT32* out_ek_handle) {
    BYTE ek_policy[32];
    get_tcg_ek_policy_sha256(ek_policy);

    BYTE in_public[512];
    buf_builder pb;
    init_builder(&pb, in_public, sizeof(in_public));
    write_16(&pb, TPM_ALG_RSA);
    write_16(&pb, TPM_ALG_SHA256);
    write_32(&pb, obj_attrs);
    write_2b(&pb, ek_policy, sizeof(ek_policy));
    write_16(&pb, TPM_ALG_AES);
    write_16(&pb, 128);
    write_16(&pb, TPM_ALG_CFB);
    write_16(&pb, TPM_ALG_NULL);
    write_16(&pb, 2048);
    write_32(&pb, 0);

    if (unique_size > 0) {
        BYTE zero_unique[256] = { 0 };
        write_2b(&pb, zero_unique, unique_size);
    }
    else {
        write_16(&pb, 0);
    }
    return tpm_create_primary_from_inpublic(h_tbs_context, in_public, (UINT16)pb.write_pos, out_ek_handle);
}

static BOOL tpm_create_primary_ek_ecc_p256_template(TBS_HCONTEXT h_tbs_context, UINT32 obj_attrs, UINT16 coord_zeros, UINT32* out_ek_handle) {
    BYTE ek_policy[32];
    get_tcg_ek_policy_sha256(ek_policy);

    BYTE in_public[256];
    buf_builder pb;
    init_builder(&pb, in_public, sizeof(in_public));
    write_16(&pb, TPM_ALG_ECC);
    write_16(&pb, TPM_ALG_SHA256);
    write_32(&pb, obj_attrs);
    write_2b(&pb, ek_policy, sizeof(ek_policy));
    write_16(&pb, TPM_ALG_AES);
    write_16(&pb, 128);
    write_16(&pb, TPM_ALG_CFB);
    write_16(&pb, TPM_ALG_NULL);
    write_16(&pb, TPM_ECC_NIST_P256);
    write_16(&pb, TPM_ALG_NULL);

    if (coord_zeros > 0) {
        BYTE zero_coord[64] = { 0 };
        write_2b(&pb, zero_coord, coord_zeros);
        write_2b(&pb, zero_coord, coord_zeros);
    }
    else {
        write_16(&pb, 0);
        write_16(&pb, 0);
    }
    return tpm_create_primary_from_inpublic(h_tbs_context, in_public, (UINT16)pb.write_pos, out_ek_handle);
}

static BOOL tpm_create_primary_ek_ecc_p384_template(TBS_HCONTEXT h_tbs_context, UINT32 obj_attrs, UINT16 coord_zeros, UINT32* out_ek_handle) {
    BYTE ek_policy[48];
    compute_tcg_ek_policy_sha384(ek_policy);

    BYTE in_public[256];
    buf_builder pb;
    init_builder(&pb, in_public, sizeof(in_public));
    write_16(&pb, TPM_ALG_ECC);
    write_16(&pb, TPM_ALG_SHA384);
    write_32(&pb, obj_attrs);
    write_2b(&pb, ek_policy, sizeof(ek_policy));
    write_16(&pb, TPM_ALG_AES);
    write_16(&pb, 256);
    write_16(&pb, TPM_ALG_CFB);
    write_16(&pb, TPM_ALG_NULL);
    write_16(&pb, TPM_ECC_NIST_P384);
    write_16(&pb, TPM_ALG_NULL);

    if (coord_zeros > 0) {
        BYTE zero_coord[64] = { 0 };
        write_2b(&pb, zero_coord, coord_zeros);
        write_2b(&pb, zero_coord, coord_zeros);
    }
    else {
        write_16(&pb, 0);
        write_16(&pb, 0);
    }
    return tpm_create_primary_from_inpublic(h_tbs_context, in_public, (UINT16)pb.write_pos, out_ek_handle);
}

static BOOL tpm_create_primary_ek_from_nv_template(TBS_HCONTEXT h_tbs_context, UINT32 tpl_nv_idx, UINT32 nonce_nv_idx, UINT32* out_ek_handle) {
    BOOL owner_bad_auth = FALSE;
    DWORD tpl_size = 0;
    BYTE* tpl_buf = tpm_read_full_nv_index(h_tbs_context, tpl_nv_idx, &tpl_size, &owner_bad_auth);
    if (!tpl_buf || tpl_size < 16 || tpl_size > 1500) {
        if (tpl_buf) free(tpl_buf);
        return FALSE;
    }

    DWORD nonce_size = 0;
    BYTE* nonce_buf = tpm_read_full_nv_index(h_tbs_context, nonce_nv_idx, &nonce_size, &owner_bad_auth);
    if (!nonce_buf || nonce_size == 0 || nonce_size > 512) {
        if (nonce_buf) free(nonce_buf);
        free(tpl_buf);
        return FALSE;
    }

    UINT16 type = (UINT16)((tpl_buf[0] << 8) | tpl_buf[1]);
    BYTE combined[1536];
    UINT16 combined_size = 0;

    if (type == TPM_ALG_RSA && tpl_size >= 2) {
        DWORD base_len = tpl_size;
        if (tpl_buf[tpl_size - 2] == 0 && tpl_buf[tpl_size - 1] == 0) {
            base_len -= 2;
        }
        if (base_len + 2 + nonce_size <= sizeof(combined)) {
            memcpy(combined, tpl_buf, base_len);
            combined[base_len] = (BYTE)((nonce_size >> 8) & 0xFF);
            combined[base_len + 1] = (BYTE)(nonce_size & 0xFF);
            memcpy(combined + base_len + 2, nonce_buf, nonce_size);
            combined_size = (UINT16)(base_len + 2 + nonce_size);
        }
    }
    else if (type == TPM_ALG_ECC && tpl_size >= 4) {
        DWORD base_len = tpl_size;
        if (tpl_buf[tpl_size - 4] == 0 && tpl_buf[tpl_size - 3] == 0 &&
            tpl_buf[tpl_size - 2] == 0 && tpl_buf[tpl_size - 1] == 0) {
            base_len -= 4;
        }
        if (base_len + 2 + nonce_size + 2 <= sizeof(combined)) {
            memcpy(combined, tpl_buf, base_len);
            combined[base_len] = (BYTE)((nonce_size >> 8) & 0xFF);
            combined[base_len + 1] = (BYTE)(nonce_size & 0xFF);
            memcpy(combined + base_len + 2, nonce_buf, nonce_size);
            combined[base_len + 2 + nonce_size] = 0;
            combined[base_len + 2 + nonce_size + 1] = 0;
            combined_size = (UINT16)(base_len + 2 + nonce_size + 2);
        }
    }

    free(nonce_buf);
    free(tpl_buf);

    if (combined_size == 0) return FALSE;
    return tpm_create_primary_from_inpublic(h_tbs_context, combined, combined_size, out_ek_handle);
}

static BOOL tpm_create_primary_ek(TBS_HCONTEXT h_tbs_context, UINT32* out_ek_handle) {
    if (tpm_create_primary_ek_rsa_template(h_tbs_context, 0x000300B2, 256, out_ek_handle)) return TRUE;
    if (tpm_create_primary_ek_rsa_template(h_tbs_context, 0x000300F2, 256, out_ek_handle)) return TRUE;
    if (tpm_create_primary_ek_rsa_template(h_tbs_context, 0x000300B2, 0, out_ek_handle)) return TRUE;
    return tpm_create_primary_ek_from_nv_template(h_tbs_context, 0x01c00004, 0x01c00003, out_ek_handle);
}

static BOOL hmac_hash(LPCWSTR alg_id, DWORD digest_len, const BYTE* key, DWORD key_len, const BYTE* data, DWORD data_len, BYTE* out_mac) {
    if (!alg_id || !key || key_len == 0 || !data || data_len == 0 || !out_mac) return FALSE;
    BCRYPT_ALG_HANDLE h_alg = NULL;
    BCRYPT_HASH_HANDLE h_hash = NULL;
    DWORD cb_obj = 0, cb_data = sizeof(DWORD);
    NTSTATUS status = BCryptOpenAlgorithmProvider(&h_alg, alg_id, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (status != STATUS_SUCCESS) return FALSE;
    status = BCryptGetProperty(h_alg, BCRYPT_OBJECT_LENGTH, (PBYTE)&cb_obj, cb_data, &cb_data, 0);
    if (status != STATUS_SUCCESS || cb_obj == 0) {
        BCryptCloseAlgorithmProvider(h_alg, 0);
        return FALSE;
    }
    BYTE* obj = (BYTE*)malloc(cb_obj);
    if (!obj) {
        BCryptCloseAlgorithmProvider(h_alg, 0);
        return FALSE;
    }
    status = BCryptCreateHash(h_alg, &h_hash, obj, cb_obj, (PUCHAR)key, key_len, 0);
    if (status == STATUS_SUCCESS) {
        status = BCryptHashData(h_hash, (PUCHAR)data, data_len, 0);
        if (status == STATUS_SUCCESS) {
            status = BCryptFinishHash(h_hash, out_mac, digest_len, 0);
        }
        BCryptDestroyHash(h_hash);
    }
    free(obj);
    BCryptCloseAlgorithmProvider(h_alg, 0);
    return (status == STATUS_SUCCESS);
}

static BOOL tcg_kdfa(
    UINT16 hash_alg,
    const BYTE* key,
    DWORD key_len,
    const char* label_sz,
    const BYTE* context_u,
    DWORD context_u_len,
    const BYTE* context_v,
    DWORD context_v_len,
    UINT32 bits,
    BYTE* out_key)
{
    LPCWSTR bcrypt_alg = (hash_alg == TPM_ALG_SHA384) ? BCRYPT_SHA384_ALGORITHM : BCRYPT_SHA256_ALGORITHM;
    DWORD hash_len = (hash_alg == TPM_ALG_SHA384) ? 48 : 32;
    DWORD out_bytes = (bits + 7) / 8;
    DWORD label_len = (DWORD)strlen(label_sz) + 1;

    DWORD buf_len = 4 + label_len + context_u_len + context_v_len + 4;
    BYTE* buf = (BYTE*)malloc(buf_len);
    if (!buf) return FALSE;

    DWORD off = 4;
    memcpy(buf + off, label_sz, label_len);
    off += label_len;
    if (context_u && context_u_len > 0) {
        memcpy(buf + off, context_u, context_u_len);
        off += context_u_len;
    }
    if (context_v && context_v_len > 0) {
        memcpy(buf + off, context_v, context_v_len);
        off += context_v_len;
    }
    patch_32(buf, off, bits);

    UINT32 counter = 1;
    DWORD generated = 0;
    BYTE block[64];
    while (generated < out_bytes) {
        patch_32(buf, 0, counter++);
        if (!hmac_hash(bcrypt_alg, hash_len, key, key_len, buf, buf_len, block)) {
            SecureZeroMemory(buf, buf_len);
            free(buf);
            return FALSE;
        }
        DWORD copy_len = out_bytes - generated;
        if (copy_len > hash_len) copy_len = hash_len;
        memcpy(out_key + generated, block, copy_len);
        generated += copy_len;
    }
    SecureZeroMemory(block, sizeof(block));
    SecureZeroMemory(buf, buf_len);
    free(buf);
    return TRUE;
}

static BOOL tcg_kdfe(
    UINT16 hash_alg,
    const BYTE* z,
    DWORD z_len,
    const char* use_sz,
    const BYTE* party_u,
    DWORD party_u_len,
    const BYTE* party_v,
    DWORD party_v_len,
    UINT32 bits,
    BYTE* out_key)
{
    DWORD hash_len = (hash_alg == TPM_ALG_SHA384) ? 48 : 32;
    DWORD out_bytes = (bits + 7) / 8;
    DWORD use_len = (DWORD)strlen(use_sz) + 1;

    DWORD buf_len = 4 + z_len + use_len + party_u_len + party_v_len;
    BYTE* buf = (BYTE*)malloc(buf_len);
    if (!buf) return FALSE;

    DWORD off = 4;
    memcpy(buf + off, z, z_len); off += z_len;
    memcpy(buf + off, use_sz, use_len); off += use_len;
    if (party_u && party_u_len > 0) { memcpy(buf + off, party_u, party_u_len); off += party_u_len; }
    if (party_v && party_v_len > 0) { memcpy(buf + off, party_v, party_v_len); off += party_v_len; }

    UINT32 counter = 1;
    DWORD generated = 0;
    BYTE block[64];
    while (generated < out_bytes) {
        patch_32(buf, 0, counter++);
        BOOL ok = (hash_alg == TPM_ALG_SHA384)
            ? calculate_sha384(buf, buf_len, block)
            : calculate_sha256(buf, buf_len, block);
        if (!ok) {
            SecureZeroMemory(buf, buf_len);
            free(buf);
            return FALSE;
        }
        DWORD copy_len = out_bytes - generated;
        if (copy_len > hash_len) copy_len = hash_len;
        memcpy(out_key + generated, block, copy_len);
        generated += copy_len;
    }
    SecureZeroMemory(block, sizeof(block));
    SecureZeroMemory(buf, buf_len);
    free(buf);
    return TRUE;
}

static BOOL aes_ecb_encrypt_block(const BYTE* key, DWORD key_len, const BYTE in[16], BYTE out[16]) {
    if (!key || (key_len != 16 && key_len != 32) || !in || !out) return FALSE;
    BCRYPT_ALG_HANDLE h_alg = NULL;
    BCRYPT_KEY_HANDLE h_key = NULL;
    DWORD cb_obj = 0, cb_data = sizeof(DWORD);
    NTSTATUS status = BCryptOpenAlgorithmProvider(&h_alg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (status != STATUS_SUCCESS) return FALSE;
    status = BCryptSetProperty(h_alg, BCRYPT_CHAINING_MODE, (PBYTE)BCRYPT_CHAIN_MODE_ECB, sizeof(BCRYPT_CHAIN_MODE_ECB), 0);
    if (status != STATUS_SUCCESS) {
        BCryptCloseAlgorithmProvider(h_alg, 0);
        return FALSE;
    }
    status = BCryptGetProperty(h_alg, BCRYPT_OBJECT_LENGTH, (PBYTE)&cb_obj, cb_data, &cb_data, 0);
    if (status != STATUS_SUCCESS || cb_obj == 0) {
        BCryptCloseAlgorithmProvider(h_alg, 0);
        return FALSE;
    }
    BYTE* obj = (BYTE*)malloc(cb_obj);
    if (!obj) {
        BCryptCloseAlgorithmProvider(h_alg, 0);
        return FALSE;
    }
    status = BCryptGenerateSymmetricKey(h_alg, &h_key, obj, cb_obj, (PUCHAR)key, key_len, 0);
    if (status == STATUS_SUCCESS) {
        DWORD res = 0;
        status = BCryptEncrypt(h_key, (PUCHAR)in, 16, NULL, NULL, 0, out, 16, &res, 0);
        BCryptDestroyKey(h_key);
    }
    free(obj);
    BCryptCloseAlgorithmProvider(h_alg, 0);
    return (status == STATUS_SUCCESS);
}

static BOOL local_software_make_credential(
    PCCERT_CONTEXT ek_cert,
    UINT16 ek_name_alg,
    UINT16 ek_sym_bits,
    const BYTE* challenge,
    UINT16 challenge_size,
    const BYTE* ak_name,
    UINT16 ak_name_size,
    BYTE* out_blob,
    UINT16* out_blob_size,
    BYTE* out_secret,
    UINT16* out_secret_size)
{
    if (!ek_cert || !ek_cert->pCertInfo || !challenge || challenge_size == 0 || challenge_size > 48 ||
        !ak_name || ak_name_size == 0 || ak_name_size > 64 ||
        !out_blob || !out_blob_size || !out_secret || !out_secret_size) {
        return FALSE;
    }
    *out_blob_size = 0;
    *out_secret_size = 0;

    if (ek_name_alg == 0) ek_name_alg = TPM_ALG_SHA256;
    if (ek_sym_bits != 128 && ek_sym_bits != 256) ek_sym_bits = 128;

    DWORD digest_len = (ek_name_alg == TPM_ALG_SHA384) ? 48 : 32;
    LPCWSTR oaep_alg = (ek_name_alg == TPM_ALG_SHA384) ? BCRYPT_SHA384_ALGORITHM : BCRYPT_SHA256_ALGORITHM;
    DWORD sym_key_bytes = ek_sym_bits / 8;

    BYTE* ek_blob = NULL;
    DWORD ek_blob_size = 0;
    if (!export_cert_public_key_blob(ek_cert, &ek_blob, &ek_blob_size) || !ek_blob || ek_blob_size < sizeof(DWORD)) {
        if (ek_blob) free(ek_blob);
        return FALSE;
    }

    BYTE seed[48] = { 0 };
    DWORD magic = *(const DWORD*)ek_blob;

    if (magic == BCRYPT_RSAPUBLIC_MAGIC) {
        if (BCryptGenRandom(NULL, seed, digest_len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != STATUS_SUCCESS) {
            free(ek_blob);
            return FALSE;
        }

        BCRYPT_ALG_HANDLE h_rsa_alg = NULL;
        BCRYPT_KEY_HANDLE h_ek_key = NULL;
        if (BCryptOpenAlgorithmProvider(&h_rsa_alg, BCRYPT_RSA_ALGORITHM, NULL, 0) != STATUS_SUCCESS) {
            SecureZeroMemory(seed, sizeof(seed));
            free(ek_blob);
            return FALSE;
        }
        if (BCryptImportKeyPair(h_rsa_alg, NULL, BCRYPT_RSAPUBLIC_BLOB, &h_ek_key, ek_blob, ek_blob_size, 0) != STATUS_SUCCESS) {
            BCryptCloseAlgorithmProvider(h_rsa_alg, 0);
            SecureZeroMemory(seed, sizeof(seed));
            free(ek_blob);
            return FALSE;
        }

        BCRYPT_OAEP_PADDING_INFO oaep = { 0 };
        oaep.pszAlgId = oaep_alg;
        oaep.pbLabel = (PUCHAR)"IDENTITY";
        oaep.cbLabel = 9;

        DWORD enc_secret_len = 0;
        NTSTATUS status = BCryptEncrypt(h_ek_key, seed, digest_len, &oaep, NULL, 0, out_secret, 1024, &enc_secret_len, BCRYPT_PAD_OAEP);
        BCryptDestroyKey(h_ek_key);
        BCryptCloseAlgorithmProvider(h_rsa_alg, 0);
        free(ek_blob);
        if (status != STATUS_SUCCESS || enc_secret_len == 0 || enc_secret_len > 1024) {
            SecureZeroMemory(seed, sizeof(seed));
            return FALSE;
        }
        *out_secret_size = (UINT16)enc_secret_len;
    }
    else {
        if (ek_blob_size < sizeof(BCRYPT_ECCKEY_BLOB)) {
            free(ek_blob);
            return FALSE;
        }
        BCRYPT_ECCKEY_BLOB* ek_hdr = (BCRYPT_ECCKEY_BLOB*)ek_blob;
        DWORD coord_len = ek_hdr->cbKey;
        if (ek_blob_size < sizeof(BCRYPT_ECCKEY_BLOB) + 2 * coord_len) {
            free(ek_blob);
            return FALSE;
        }

        LPCWSTR ecdh_alg = NULL;
        DWORD ecdh_magic = 0;
        DWORD key_bits = 0;
        if (coord_len == 32) { ecdh_alg = BCRYPT_ECDH_P256_ALGORITHM; ecdh_magic = BCRYPT_ECDH_PUBLIC_P256_MAGIC; key_bits = 256; }
        else if (coord_len == 48) { ecdh_alg = BCRYPT_ECDH_P384_ALGORITHM; ecdh_magic = BCRYPT_ECDH_PUBLIC_P384_MAGIC; key_bits = 384; }
        else if (coord_len == 66) { ecdh_alg = BCRYPT_ECDH_P521_ALGORITHM; ecdh_magic = BCRYPT_ECDH_PUBLIC_P521_MAGIC; key_bits = 521; }
        if (!ecdh_alg) {
            free(ek_blob);
            return FALSE;
        }

        ek_hdr->dwMagic = ecdh_magic;
        const BYTE* ek_x = ek_blob + sizeof(BCRYPT_ECCKEY_BLOB);

        BCRYPT_ALG_HANDLE h_ecdh = NULL;
        BCRYPT_KEY_HANDLE h_ek_pub = NULL;
        BCRYPT_KEY_HANDLE h_eph = NULL;
        BCRYPT_SECRET_HANDLE h_secret = NULL;
        BOOL ecc_ok = FALSE;

        if (BCryptOpenAlgorithmProvider(&h_ecdh, ecdh_alg, NULL, 0) == STATUS_SUCCESS) {
            if (BCryptImportKeyPair(h_ecdh, NULL, BCRYPT_ECCPUBLIC_BLOB, &h_ek_pub, ek_blob, ek_blob_size, 0) == STATUS_SUCCESS &&
                BCryptGenerateKeyPair(h_ecdh, &h_eph, key_bits, 0) == STATUS_SUCCESS &&
                BCryptFinalizeKeyPair(h_eph, 0) == STATUS_SUCCESS) {

                BYTE eph_pub_buf[256];
                DWORD eph_pub_size = 0;
                if (BCryptExportKey(h_eph, NULL, BCRYPT_ECCPUBLIC_BLOB, eph_pub_buf, sizeof(eph_pub_buf), &eph_pub_size, 0) == STATUS_SUCCESS &&
                    eph_pub_size >= sizeof(BCRYPT_ECCKEY_BLOB) + 2 * coord_len) {

                    const BYTE* eph_x = eph_pub_buf + sizeof(BCRYPT_ECCKEY_BLOB);
                    const BYTE* eph_y = eph_x + coord_len;

                    if (BCryptSecretAgreement(h_eph, h_ek_pub, &h_secret, 0) == STATUS_SUCCESS) {
                        BYTE raw_z[128];
                        DWORD raw_z_len = 0;
                        if (BCryptDeriveKey(h_secret, BCRYPT_KDF_RAW_SECRET, NULL, raw_z, sizeof(raw_z), &raw_z_len, 0) == STATUS_SUCCESS &&
                            raw_z_len == coord_len) {

                            BYTE z_be[128];
                            for (DWORD i = 0; i < coord_len; i++) {
                                z_be[i] = raw_z[coord_len - 1 - i];
                            }
                            SecureZeroMemory(raw_z, sizeof(raw_z));

                            if (tcg_kdfe(ek_name_alg, z_be, coord_len, "IDENTITY", eph_x, coord_len, ek_x, coord_len, digest_len * 8, seed)) {
                                buf_builder sb;
                                init_builder(&sb, out_secret, 1024);
                                write_2b(&sb, eph_x, (UINT16)coord_len);
                                write_2b(&sb, eph_y, (UINT16)coord_len);
                                *out_secret_size = (UINT16)sb.write_pos;
                                ecc_ok = TRUE;
                            }
                            SecureZeroMemory(z_be, sizeof(z_be));
                        }
                        BCryptDestroySecret(h_secret);
                    }
                }
            }
            if (h_eph) BCryptDestroyKey(h_eph);
            if (h_ek_pub) BCryptDestroyKey(h_ek_pub);
            BCryptCloseAlgorithmProvider(h_ecdh, 0);
        }
        free(ek_blob);
        if (!ecc_ok) {
            SecureZeroMemory(seed, sizeof(seed));
            return FALSE;
        }
    }

    BYTE hmac_key[48] = { 0 };
    if (!tcg_kdfa(ek_name_alg, seed, digest_len, "INTEGRITY", NULL, 0, NULL, 0, digest_len * 8, hmac_key)) {
        SecureZeroMemory(seed, sizeof(seed));
        return FALSE;
    }

    BYTE sym_key[32] = { 0 };
    if (!tcg_kdfa(ek_name_alg, seed, digest_len, "STORAGE", ak_name, ak_name_size, NULL, 0, ek_sym_bits, sym_key)) {
        SecureZeroMemory(seed, sizeof(seed));
        SecureZeroMemory(hmac_key, sizeof(hmac_key));
        return FALSE;
    }
    SecureZeroMemory(seed, sizeof(seed));

    BYTE pt[64] = { 0 };
    pt[0] = (BYTE)((challenge_size >> 8) & 0xFF);
    pt[1] = (BYTE)(challenge_size & 0xFF);
    memcpy(pt + 2, challenge, challenge_size);
    UINT32 pt_len = 2 + challenge_size;

    BYTE ct[64] = { 0 };
    BYTE iv[16] = { 0 };
    BYTE pad[16] = { 0 };
    UINT32 pos = 0;
    while (pos < pt_len) {
        if (!aes_ecb_encrypt_block(sym_key, sym_key_bytes, iv, pad)) {
            SecureZeroMemory(sym_key, sizeof(sym_key));
            SecureZeroMemory(hmac_key, sizeof(hmac_key));
            return FALSE;
        }
        UINT32 chunk = pt_len - pos;
        if (chunk > 16) chunk = 16;
        for (UINT32 k = 0; k < chunk; k++) {
            ct[pos + k] = pt[pos + k] ^ pad[k];
            iv[k] = ct[pos + k];
        }
        pos += chunk;
    }
    SecureZeroMemory(sym_key, sizeof(sym_key));

    BYTE hmac_target[160];
    if (pt_len + ak_name_size > sizeof(hmac_target)) {
        SecureZeroMemory(hmac_key, sizeof(hmac_key));
        return FALSE;
    }
    memcpy(hmac_target, ct, pt_len);
    memcpy(hmac_target + pt_len, ak_name, ak_name_size);
    BYTE outer_hmac[48] = { 0 };
    LPCWSTR hmac_alg = (ek_name_alg == TPM_ALG_SHA384) ? BCRYPT_SHA384_ALGORITHM : BCRYPT_SHA256_ALGORITHM;
    if (!hmac_hash(hmac_alg, digest_len, hmac_key, digest_len, hmac_target, pt_len + ak_name_size, outer_hmac)) {
        SecureZeroMemory(hmac_key, sizeof(hmac_key));
        return FALSE;
    }
    SecureZeroMemory(hmac_key, sizeof(hmac_key));

    out_blob[0] = (BYTE)((digest_len >> 8) & 0xFF);
    out_blob[1] = (BYTE)(digest_len & 0xFF);
    memcpy(out_blob + 2, outer_hmac, digest_len);
    memcpy(out_blob + 2 + digest_len, ct, pt_len);
    *out_blob_size = (UINT16)(2 + digest_len + pt_len);
    return TRUE;
}

static BOOL validate_and_compute_ak_names(
    const BYTE* ak_pub_tpm2b,
    DWORD ak_pub_tpm2b_size,
    const BYTE* reported_ak_name,
    UINT16 reported_ak_name_size,
    const BYTE* reported_ak_qn,
    UINT16 reported_ak_qn_size,
    BYTE out_ak_name[34],
    BYTE out_expected_qn[34])
{
    if (!ak_pub_tpm2b || ak_pub_tpm2b_size < 14 || !reported_ak_name || !reported_ak_qn || !out_ak_name || !out_expected_qn) return FALSE;

    buf_parser p;
    init_parser(&p, ak_pub_tpm2b, ak_pub_tpm2b_size);
    UINT16 pub_size = read_16(&p);
    if (pub_size == 0 || p.size - p.read_pos != pub_size) return FALSE;
    UINT32 max_end = p.read_pos + pub_size;

    UINT16 type = read_16(&p);
    UINT16 name_alg = read_16(&p);
    if (type != TPM_ALG_RSA || name_alg != TPM_ALG_SHA256) return FALSE;

    UINT32 attrs = read_32(&p);
    if (attrs != 0x00050072) return FALSE;

    UINT16 auth_policy_size = read_16(&p);
    if (auth_policy_size != 0 || p.size - p.read_pos < auth_policy_size || p.read_pos + auth_policy_size > max_end) return FALSE;
    p.read_pos += auth_policy_size;

    if (p.read_pos + 12 > max_end) return FALSE;
    if (read_16(&p) != TPM_ALG_NULL) return FALSE;
    if (read_16(&p) != TPM_ALG_RSASSA) return FALSE;
    if (read_16(&p) != TPM_ALG_SHA256) return FALSE;
    if (read_16(&p) != 2048) return FALSE;
    UINT32 exp = read_32(&p);
    if (exp != 0 && exp != 65537) return FALSE;

    if (p.read_pos + 2 > max_end) return FALSE;
    UINT16 mod_size = read_16(&p);
    if (mod_size != 256 || p.read_pos + mod_size != max_end) return FALSE;
    if ((p.buf[p.read_pos] & 0x80U) == 0) return FALSE;

    out_ak_name[0] = 0x00;
    out_ak_name[1] = 0x0B;
    calculate_sha256(ak_pub_tpm2b + 2, pub_size, out_ak_name + 2);

    if (reported_ak_name_size != 34 || memcmp(reported_ak_name, out_ak_name, 34) != 0) {
        return FALSE;
    }

    BYTE qn_seed_concat[38] = { 0 };
    qn_seed_concat[0] = 0x40;
    qn_seed_concat[1] = 0x00;
    qn_seed_concat[2] = 0x00;
    qn_seed_concat[3] = 0x0B;
    memcpy(qn_seed_concat + 4, out_ak_name, 34);

    out_expected_qn[0] = 0x00;
    out_expected_qn[1] = 0x0B;
    calculate_sha256(qn_seed_concat, sizeof(qn_seed_concat), out_expected_qn + 2);

    if (reported_ak_qn_size != 34 || memcmp(reported_ak_qn, out_expected_qn, 34) != 0) {
        return FALSE;
    }

    return TRUE;
}

static BOOL tpm_activate_credential(TBS_HCONTEXT h_tbs_context, UINT32 ak_handle, UINT32 ek_handle, UINT32 policy_session_handle,
    const BYTE* blob, UINT16 blob_size,
    const BYTE* secret, UINT16 secret_size,
    BYTE* out_decrypted, UINT16* out_decrypted_size) {
    if (!h_tbs_context || ak_handle == 0 || ek_handle == 0 || !blob || blob_size == 0 || !secret || secret_size == 0 || !out_decrypted || !out_decrypted_size) return FALSE;
    *out_decrypted_size = 0;

    BYTE cmd[4096];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_ActivateCredential);
    write_32(&b, ak_handle);
    write_32(&b, ek_handle);

    write_32(&b, 18);
    write_32(&b, TPM_RS_PW);
    write_16(&b, 0); write_8(&b, 0); write_16(&b, 0);
    write_32(&b, policy_session_handle);
    write_16(&b, 0); write_8(&b, 0); write_16(&b, 0);

    write_2b(&b, blob, blob_size);
    write_2b(&b, secret, secret_size);
    patch_32(cmd, 2, b.write_pos);

    BYTE resp[2048];
    UINT32 resp_size = sizeof(resp);
    if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size)) return FALSE;
    if (resp_size < 10) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    UINT16 tag = read_16(&p);
    read_32(&p);
    if (read_32(&p) != 0) return FALSE;
    if (tag == TPM_ST_SESSIONS) read_32(&p);

    *out_decrypted_size = read_2b(&p, out_decrypted, 128);
    return (*out_decrypted_size > 0);
}

static BOOL tpm_enumerate_persistent_handles(TBS_HCONTEXT h_tbs_context, UINT32* out_handles, UINT32* out_count) {
    if (!h_tbs_context || !out_handles || !out_count) return FALSE;
    *out_count = 0;

    BYTE cmd[128];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_NO_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_GetCapability);
    write_32(&b, TPM_CAP_HANDLES);
    write_32(&b, 0x81000000);
    write_32(&b, 64);
    patch_32(cmd, 2, b.write_pos);

    BYTE resp[4096];
    UINT32 resp_size = sizeof(resp);
    if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size)) return FALSE;
    if (resp_size < 10) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    read_16(&p); read_32(&p);
    if (read_32(&p) != 0) return FALSE;

    read_8(&p);
    if (read_32(&p) != TPM_CAP_HANDLES) return FALSE;

    UINT32 count = read_32(&p);
    if (count > 64) count = 64;
    if (p.size - p.read_pos < count * 4) return FALSE;
    *out_count = count;

    for (UINT32 i = 0; i < count; i++) {
        out_handles[i] = read_32(&p);
    }
    return TRUE;
}

static BOOL ek_public_attributes_valid(const BYTE* ek_pub_tpm2b, DWORD size) {
    if (!ek_pub_tpm2b || size < 12) return FALSE;
    UINT16 pub_size = (UINT16)((ek_pub_tpm2b[0] << 8) | ek_pub_tpm2b[1]);
    if (pub_size < 10 || size < (DWORD)(2 + pub_size)) return FALSE;
    UINT32 attrs = ((UINT32)ek_pub_tpm2b[6] << 24) |
        ((UINT32)ek_pub_tpm2b[7] << 16) |
        ((UINT32)ek_pub_tpm2b[8] << 8) |
        ((UINT32)ek_pub_tpm2b[9]);
    if ((attrs & 0x00030012U) != 0x00030012U) return FALSE;
    if ((attrs & 0x00040000U) != 0) return FALSE;
    return TRUE;
}

static void get_ek_policy_params_from_public(const BYTE* ek_pub_tpm2b, DWORD size, UINT16* out_name_alg, UINT16* out_sym_bits) {
    *out_name_alg = TPM_ALG_SHA256;
    *out_sym_bits = 128;
    if (!ek_pub_tpm2b || size < 10) return;

    UINT16 type = (UINT16)((ek_pub_tpm2b[2] << 8) | ek_pub_tpm2b[3]);
    UINT16 name_alg = (UINT16)((ek_pub_tpm2b[4] << 8) | ek_pub_tpm2b[5]);
    if (name_alg == TPM_ALG_SHA256 || name_alg == TPM_ALG_SHA384) {
        *out_name_alg = name_alg;
    }
    if (type == TPM_ALG_RSA) {
        UINT16 n = 0, s = 128, ms = 0;
        UINT32 attrs = 0, exp = 0;
        BYTE* mod = NULL;
        if (parse_tpm2b_public_rsa_ex(ek_pub_tpm2b, size, &n, &s, &attrs, &exp, &mod, &ms)) {
            *out_sym_bits = s;
            free(mod);
        }
    }
    else if (type == TPM_ALG_ECC) {
        UINT16 c = 0, s = 128, n = 0;
        BYTE* x = NULL, * y = NULL;
        UINT16 xs = 0, ys = 0;
        if (parse_tpm2b_public_ecc_ex(ek_pub_tpm2b, size, &n, &s, &c, &x, &xs, &y, &ys)) {
            *out_sym_bits = s;
            free(x);
            free(y);
        }
    }
}

static BOOL tpm_acquire_ek_handle_for_cert(
    TBS_HCONTEXT h_tbs_context,
    PCCERT_CONTEXT ek_cert,
    UINT32* out_ek_handle,
    BOOL* out_is_transient,
    UINT16* out_name_alg,
    UINT16* out_sym_bits)
{
    if (!h_tbs_context || !ek_cert || !out_ek_handle || !out_is_transient) return FALSE;
    *out_ek_handle = 0;
    *out_is_transient = FALSE;
    if (out_name_alg) *out_name_alg = TPM_ALG_SHA256;
    if (out_sym_bits) *out_sym_bits = 128;

    UINT32 handles[64] = { 0 };
    UINT32 handle_count = 0;
    if (tpm_enumerate_persistent_handles(h_tbs_context, handles, &handle_count)) {
        for (UINT32 i = 0; i < handle_count; i++) {
            if (handles[i] >= 0x81010000 && handles[i] <= 0x810100FF) {
                BYTE* ek_pub_tpm2b = NULL;
                DWORD ek_pub_tpm2b_size = 0;
                if (tpm_read_public_area(h_tbs_context, handles[i], &ek_pub_tpm2b, &ek_pub_tpm2b_size)) {
                    if (ek_public_attributes_valid(ek_pub_tpm2b, ek_pub_tpm2b_size)) {
                        DWORD bcrypt_blob_size = 0;
                        BYTE* bcrypt_blob = tpm_public_to_bcrypt_blob(ek_pub_tpm2b, ek_pub_tpm2b_size, &bcrypt_blob_size);
                        if (bcrypt_blob) {
                            if (ekpub_matches_cert(ek_cert, bcrypt_blob, bcrypt_blob_size)) {
                                UINT16 na = TPM_ALG_SHA256, sb = 128;
                                get_ek_policy_params_from_public(ek_pub_tpm2b, ek_pub_tpm2b_size, &na, &sb);
                                if (out_name_alg) *out_name_alg = na;
                                if (out_sym_bits) *out_sym_bits = sb;
                                *out_ek_handle = handles[i];
                                *out_is_transient = FALSE;
                                free(bcrypt_blob);
                                free(ek_pub_tpm2b);
                                return TRUE;
                            }
                            free(bcrypt_blob);
                        }
                    }
                    free(ek_pub_tpm2b);
                }
            }
        }
    }

    for (int t = 0; t < 13; t++) {
        UINT32 h = 0;
        BOOL created = FALSE;
        switch (t) {
        case 0: created = tpm_create_primary_ek_rsa_template(h_tbs_context, 0x000300B2, 256, &h); break;
        case 1: created = tpm_create_primary_ek_rsa_template(h_tbs_context, 0x000300F2, 256, &h); break;
        case 2: created = tpm_create_primary_ek_rsa_template(h_tbs_context, 0x000300B2, 0, &h); break;
        case 3: created = tpm_create_primary_ek_from_nv_template(h_tbs_context, 0x01c00004, 0x01c00003, &h); break;
        case 4: created = tpm_create_primary_ek_ecc_p256_template(h_tbs_context, 0x000300B2, 32, &h); break;
        case 5: created = tpm_create_primary_ek_ecc_p256_template(h_tbs_context, 0x000300F2, 32, &h); break;
        case 6: created = tpm_create_primary_ek_ecc_p256_template(h_tbs_context, 0x000300B2, 0, &h); break;
        case 7: created = tpm_create_primary_ek_from_nv_template(h_tbs_context, 0x01c0000c, 0x01c0000b, &h); break;
        case 8: created = tpm_create_primary_ek_ecc_p384_template(h_tbs_context, 0x000300B2, 48, &h); break;
        case 9: created = tpm_create_primary_ek_ecc_p384_template(h_tbs_context, 0x000300F2, 48, &h); break;
        case 10: created = tpm_create_primary_ek_ecc_p384_template(h_tbs_context, 0x000300B2, 0, &h); break;
        case 11: created = tpm_create_primary_ek_from_nv_template(h_tbs_context, 0x01c00018, 0x01c00017, &h); break;
        case 12: created = tpm_create_primary_ek_from_nv_template(h_tbs_context, 0x01c00014, 0x01c00013, &h); break;
        }
        if (!created || h == 0) continue;

        BYTE* ek_pub_tpm2b = NULL;
        DWORD ek_pub_tpm2b_size = 0;
        BOOL matched = FALSE;
        if (tpm_read_public_area(h_tbs_context, h, &ek_pub_tpm2b, &ek_pub_tpm2b_size)) {
            DWORD bcrypt_blob_size = 0;
            BYTE* bcrypt_blob = tpm_public_to_bcrypt_blob(ek_pub_tpm2b, ek_pub_tpm2b_size, &bcrypt_blob_size);
            if (bcrypt_blob) {
                if (ekpub_matches_cert(ek_cert, bcrypt_blob, bcrypt_blob_size)) {
                    UINT16 na = TPM_ALG_SHA256, sb = 128;
                    get_ek_policy_params_from_public(ek_pub_tpm2b, ek_pub_tpm2b_size, &na, &sb);
                    if (out_name_alg) *out_name_alg = na;
                    if (out_sym_bits) *out_sym_bits = sb;
                    *out_ek_handle = h;
                    *out_is_transient = TRUE;
                    matched = TRUE;
                }
                free(bcrypt_blob);
            }
            free(ek_pub_tpm2b);
        }
        if (matched) return TRUE;
        tpm_flush_context(h_tbs_context, h);
    }

    return FALSE;
}

BOOL tpm_find_matching_ek_pub(PCCERT_CONTEXT ekCert, BYTE** outEkPub, DWORD* outEkPubSize) {
    if (!ekCert || !outEkPub || !outEkPubSize) return FALSE;
    *outEkPub = NULL;
    *outEkPubSize = 0;

    TBS_CONTEXT_PARAMS2 params = { 0 };
    params.version = TBS_CONTEXT_VERSION_TWO;
    params.includeTpm20 = 1;
    TBS_HCONTEXT h_tbs = 0;
    if (Tbsi_Context_Create((PCTBS_CONTEXT_PARAMS)&params, &h_tbs) == TBS_SUCCESS) {
        UINT32 ek_handle = 0;
        BOOL is_transient = FALSE;
        if (tpm_acquire_ek_handle_for_cert(h_tbs, ekCert, &ek_handle, &is_transient, NULL, NULL)) {
            BYTE* ek_pub_tpm2b = NULL;
            DWORD ek_pub_tpm2b_size = 0;
            if (tpm_read_public_area(h_tbs, ek_handle, &ek_pub_tpm2b, &ek_pub_tpm2b_size)) {
                DWORD blob_size = 0;
                BYTE* blob = tpm_public_to_bcrypt_blob(ek_pub_tpm2b, ek_pub_tpm2b_size, &blob_size);
                if (blob) {
                    *outEkPub = blob;
                    *outEkPubSize = blob_size;
                }
                free(ek_pub_tpm2b);
            }
            if (is_transient) tpm_flush_context(h_tbs, ek_handle);
        }
        Tbsip_Context_Close(h_tbs);
        if (*outEkPub) return TRUE;
    }

    NCRYPT_PROV_HANDLE h_prov = 0;
    if (NCryptOpenStorageProvider(&h_prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) == ERROR_SUCCESS) {
        DWORD sz = 0;
        if (NCryptGetProperty(h_prov, NCRYPT_PCP_EKPUB_PROPERTY, NULL, 0, &sz, 0) == ERROR_SUCCESS && sz > 0) {
            BYTE* pcp_ek = (BYTE*)malloc(sz);
            if (pcp_ek) {
                DWORD pcp_size = 0;
                if (NCryptGetProperty(h_prov, NCRYPT_PCP_EKPUB_PROPERTY, pcp_ek, sz, &pcp_size, 0) == ERROR_SUCCESS &&
                    ekpub_matches_cert(ekCert, pcp_ek, pcp_size)) {
                    *outEkPub = pcp_ek;
                    *outEkPubSize = pcp_size;
                    pcp_ek = NULL;
                }
                free(pcp_ek);
            }
        }
        NCryptFreeObject(h_prov);
    }

    return (*outEkPub != NULL);
}

BOOL tpm_compute_amd_ek_lookup_hashes(const BYTE* ekPub, DWORD ekPubSize, char outHex64[65], char outHex32[33]) {
    if (outHex64) outHex64[0] = '\0';
    if (outHex32) outHex32[0] = '\0';
    if (!ekPub || ekPubSize < sizeof(BCRYPT_RSAKEY_BLOB)) return FALSE;

    const BCRYPT_RSAKEY_BLOB* hdr = (const BCRYPT_RSAKEY_BLOB*)ekPub;
    if (hdr->Magic != BCRYPT_RSAPUBLIC_MAGIC || hdr->cbModulus == 0 ||
        ekPubSize < sizeof(BCRYPT_RSAKEY_BLOB) + hdr->cbPublicExp + hdr->cbModulus) {
        return FALSE;
    }

    const BYTE* exp_bytes = ekPub + sizeof(BCRYPT_RSAKEY_BLOB);
    DWORD exp_val = 0;
    for (DWORD i = 0; i < hdr->cbPublicExp; i++) {
        exp_val = (exp_val << 8) | exp_bytes[i];
    }

    const BYTE* mod_bytes = exp_bytes + hdr->cbPublicExp;
    DWORD buf_len = 8 + hdr->cbModulus;
    BYTE* buf = (BYTE*)malloc(buf_len);
    if (!buf) return FALSE;

    buf[0] = 0x00; buf[1] = 0x00; buf[2] = 0x22; buf[3] = 0x22;
    patch_32(buf, 4, exp_val);
    memcpy(buf + 8, mod_bytes, hdr->cbModulus);

    BYTE digest[32];
    BOOL ok = calculate_sha256(buf, buf_len, digest);
    free(buf);
    if (!ok) return FALSE;

    if (outHex64) {
        for (int i = 0; i < 32; i++) StringCchPrintfA(outHex64 + i * 2, 3, "%02X", digest[i]);
        outHex64[64] = '\0';
    }
    if (outHex32) {
        for (int i = 0; i < 16; i++) StringCchPrintfA(outHex32 + i * 2, 3, "%02X", digest[i]);
        outHex32[32] = '\0';
    }
    return TRUE;
}

static BOOL execute_possession_challenge(
    TBS_HCONTEXT h_tbs_context,
    PCCERT_CONTEXT ek_cert,
    UINT32 ek_handle,
    UINT16 ek_name_alg,
    UINT16 ek_sym_bits,
    UINT32 ak_handle,
    const BYTE* ak_name,
    UINT16 ak_name_size,
    BYTE out_secret[32])
{
    if (!h_tbs_context || !ek_cert || ek_handle == 0 || ak_handle == 0 || !ak_name || ak_name_size == 0) return FALSE;

    UINT32 policy_session = 0;
    if (!tpm_start_auth_session(h_tbs_context, ek_name_alg, &policy_session)) return FALSE;

    if (!tpm_policy_secret(h_tbs_context, policy_session)) {
        tpm_flush_context(h_tbs_context, policy_session);
        return FALSE;
    }

    BYTE challenge[32];
    if (BCryptGenRandom(NULL, challenge, sizeof(challenge), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != STATUS_SUCCESS) {
        tpm_flush_context(h_tbs_context, policy_session);
        return FALSE;
    }

    BYTE blob[1024];
    UINT16 blob_size = 0;
    BYTE secret[1024];
    UINT16 secret_size = 0;
    if (!local_software_make_credential(ek_cert, ek_name_alg, ek_sym_bits, challenge, sizeof(challenge), ak_name, ak_name_size, blob, &blob_size, secret, &secret_size)) {
        SecureZeroMemory(challenge, sizeof(challenge));
        tpm_flush_context(h_tbs_context, policy_session);
        return FALSE;
    }

    BYTE decrypted_challenge[128];
    UINT16 decrypted_size = 0;
    BOOL validated = tpm_activate_credential(h_tbs_context, ak_handle, ek_handle, policy_session, blob, blob_size, secret, secret_size, decrypted_challenge, &decrypted_size);

    tpm_flush_context(h_tbs_context, policy_session);

    BOOL match = (validated && decrypted_size == 32 && memcmp(challenge, decrypted_challenge, 32) == 0);
    if (match && out_secret) {
        memcpy(out_secret, challenge, 32);
    }
    SecureZeroMemory(challenge, sizeof(challenge));
    SecureZeroMemory(decrypted_challenge, sizeof(decrypted_challenge));
    return match;
}

static BOOL read_ncrypt_property_bytes(NCRYPT_PROV_HANDLE h_prov, LPCWSTR prop, BYTE** out_buf, DWORD* out_size) {
    DWORD size = 0;
    SECURITY_STATUS s;
    BYTE* buf;

    if (!h_prov || !prop || !out_buf || !out_size) return FALSE;
    *out_buf = NULL;
    *out_size = 0;

    s = NCryptGetProperty(h_prov, prop, NULL, 0, &size, 0);
    if (s != ERROR_SUCCESS && s != NTE_BUFFER_TOO_SMALL) return FALSE;
    if (size == 0) return FALSE;

    buf = (BYTE*)malloc(size);
    if (!buf) return FALSE;

    s = NCryptGetProperty(h_prov, prop, buf, size, &size, 0);
    if (s != ERROR_SUCCESS) {
        free(buf);
        return FALSE;
    }

    *out_buf = buf;
    *out_size = size;
    return TRUE;
}

static BOOL read_ncrypt_property_string(NCRYPT_PROV_HANDLE h_prov, LPCWSTR prop, char* out, size_t out_chars) {
    DWORD size = 0;
    SECURITY_STATUS s;
    WCHAR* w_buf = NULL;

    if (!h_prov || !prop || !out || out_chars == 0) return FALSE;
    out[0] = '\0';

    s = NCryptGetProperty(h_prov, prop, NULL, 0, &size, 0);
    if (s != ERROR_SUCCESS && s != NTE_BUFFER_TOO_SMALL) return FALSE;
    if (size == 0) return TRUE;

    w_buf = (WCHAR*)calloc(1, size + sizeof(WCHAR));
    if (!w_buf) return FALSE;

    s = NCryptGetProperty(h_prov, prop, (PBYTE)w_buf, size, &size, 0);
    if (s != ERROR_SUCCESS) {
        free(w_buf);
        return FALSE;
    }

    w_buf[size / sizeof(WCHAR)] = L'\0';
    int cb_out = (out_chars > 0x7FFFFFFF) ? 0x7FFFFFFF : (int)out_chars;
    if (!WideCharToMultiByte(CP_UTF8, 0, w_buf, -1, out, cb_out, NULL, NULL)) {
        free(w_buf);
        out[0] = '\0';
        return FALSE;
    }

    free(w_buf);
    return TRUE;
}

static void parse_platform_type_string(TPMINFO* info) {
    if (!info) return;

    const char* p_version = strstr(info->providerType, "TPM-Version:");
    if (p_version) {
        p_version += 12;
        if (strncmp(p_version, "2.0", 3) == 0) {
            info->isTpm2 = TRUE;
            info->tpmVersionRaw = 2;
        }
        else if (strncmp(p_version, "1.2", 3) == 0) {
            info->isTpm2 = FALSE;
            info->tpmVersionRaw = 1;
        }
    }

    const char* p_vendor = strstr(info->providerType, "VendorID:'");
    if (p_vendor) {
        p_vendor += 10;
        char vendor[5] = { 0 };
        int i = 0;
        while (p_vendor[i] && p_vendor[i] != '\'' && i < 4) {
            vendor[i] = p_vendor[i];
            i++;
        }
        vendor[i] = '\0';
        if (i > 0) {
            StringCchCopyA(info->manufacturerIdText, _countof(info->manufacturerIdText), vendor);
            DWORD mfg_id = 0;
            for (int k = 0; k < i; k++) mfg_id = (mfg_id << 8) | (BYTE)vendor[k];
            for (int k = i; k < 4; k++) mfg_id = (mfg_id << 8);
            info->manufacturerId = mfg_id;
        }
    }

    if (!info->vendorString[0] || strcmp(info->vendorString, "----") == 0) {
        StringCchCopyA(info->vendorString, _countof(info->vendorString), info->manufacturerIdText);
    }
}

BOOL get_tpm_info_via_ncrypt(TPMINFO* info) {
    if (!info) return FALSE;
    if (info->ekPub) {
        free(info->ekPub);
        info->ekPub = NULL;
    }
    ZeroMemory(info, sizeof(*info));
    NCRYPT_PROV_HANDLE h_prov = 0;
    SECURITY_STATUS s;

    s = NCryptOpenStorageProvider(&h_prov, MS_PLATFORM_CRYPTO_PROVIDER, 0);
    if (s != ERROR_SUCCESS) return FALSE;

    if (!read_ncrypt_property_string(h_prov, BCRYPT_PCP_PLATFORM_TYPE_PROPERTY, info->providerType, sizeof(info->providerType))) {
        StringCchCopyA(info->providerType, _countof(info->providerType), "(unknown)");
    }

    if (!read_ncrypt_property_string(h_prov, BCRYPT_PCP_PROVIDER_VERSION_PROPERTY, info->providerVersion, sizeof(info->providerVersion))) {
        StringCchCopyA(info->providerVersion, _countof(info->providerVersion), "(unknown)");
    }

    DWORD tpm_ver = 0;
    DWORD cb_read = sizeof(tpm_ver);
    s = NCryptGetProperty(h_prov, NCRYPT_PCP_TPM_VERSION_PROPERTY, (PBYTE)&tpm_ver, sizeof(tpm_ver), &cb_read, 0);
    if (s == ERROR_SUCCESS) {
        info->hasTpm = TRUE;
        info->isTpm2 = (tpm_ver == 2);
        info->tpmVersionRaw = tpm_ver;
    }

    DWORD mfg_id = 0;
    cb_read = sizeof(mfg_id);
    s = NCryptGetProperty(h_prov, NCRYPT_PCP_TPM_MANUFACTURER_ID_PROPERTY, (PBYTE)&mfg_id, sizeof(mfg_id), &cb_read, 0);
    if (s == ERROR_SUCCESS) {
        info->manufacturerId = mfg_id;
        info->manufacturerIdText[0] = (char)((mfg_id >> 24) & 0xFF);
        info->manufacturerIdText[1] = (char)((mfg_id >> 16) & 0xFF);
        info->manufacturerIdText[2] = (char)((mfg_id >> 8) & 0xFF);
        info->manufacturerIdText[3] = (char)(mfg_id & 0xFF);
        info->manufacturerIdText[4] = '\0';
    }
    else {
        StringCchCopyA(info->manufacturerIdText, _countof(info->manufacturerIdText), "----");
    }

    ULONGLONG fw_ver = 0;
    cb_read = sizeof(fw_ver);
    s = NCryptGetProperty(h_prov, NCRYPT_PCP_TPM_FW_VERSION_PROPERTY, (PBYTE)&fw_ver, sizeof(fw_ver), &cb_read, 0);
    if (s == ERROR_SUCCESS) {
        info->firmwareVersion = fw_ver;
        info->firmwareVersion1 = (DWORD)(fw_ver >> 32);
        info->firmwareVersion2 = (DWORD)(fw_ver & 0xFFFFFFFF);
    }

    if (!info->familyIndicatorText[0]) {
        StringCchCopyA(info->familyIndicatorText, _countof(info->familyIndicatorText), info->isTpm2 ? "2.0" : "1.2");
    }
    if (!info->vendorString[0]) {
        StringCchCopyA(info->vendorString, _countof(info->vendorString), info->manufacturerIdText);
    }

    parse_platform_type_string(info);

    info->ekPub = NULL;
    info->ekPubSize = 0;

    TBS_CONTEXT_PARAMS2 params = { 0 };
    params.version = TBS_CONTEXT_VERSION_TWO;
    params.includeTpm20 = 1;
    TBS_HCONTEXT h_tbs_context = 0;
    BOOL nvram_success = FALSE;

    if (Tbsi_Context_Create((PCTBS_CONTEXT_PARAMS)&params, &h_tbs_context) == TBS_SUCCESS) {
        UINT32 handles[64] = { 0 };
        UINT32 handle_count = 0;
        if (tpm_enumerate_persistent_handles(h_tbs_context, handles, &handle_count)) {
            for (UINT32 i = 0; i < handle_count; i++) {
                if (handles[i] >= 0x81010000 && handles[i] <= 0x810100FF) {
                    BYTE* ek_pub_tpm2b = NULL;
                    DWORD ek_pub_tpm2b_size = 0;
                    if (tpm_read_public_area(h_tbs_context, handles[i], &ek_pub_tpm2b, &ek_pub_tpm2b_size)) {
                        DWORD bcrypt_blob_size = 0;
                        BYTE* bcrypt_blob = tpm_public_to_bcrypt_blob(ek_pub_tpm2b, ek_pub_tpm2b_size, &bcrypt_blob_size);
                        if (bcrypt_blob) {
                            info->ekPub = bcrypt_blob;
                            info->ekPubSize = bcrypt_blob_size;
                            sha256_hex(info->ekPub, info->ekPubSize, info->ekPubSha256);
                            nvram_success = TRUE;
                        }
                        free(ek_pub_tpm2b);
                        if (nvram_success) break;
                    }
                }
            }
        }
        if (!nvram_success) {
            UINT32 dynamic_ek_handle = 0;
            if (tpm_create_primary_ek(h_tbs_context, &dynamic_ek_handle)) {
                BYTE* ek_pub_tpm2b = NULL;
                DWORD ek_pub_tpm2b_size = 0;
                if (tpm_read_public_area(h_tbs_context, dynamic_ek_handle, &ek_pub_tpm2b, &ek_pub_tpm2b_size)) {
                    DWORD bcrypt_blob_size = 0;
                    BYTE* bcrypt_blob = tpm_public_to_bcrypt_blob(ek_pub_tpm2b, ek_pub_tpm2b_size, &bcrypt_blob_size);
                    if (bcrypt_blob) {
                        info->ekPub = bcrypt_blob;
                        info->ekPubSize = bcrypt_blob_size;
                        sha256_hex(info->ekPub, info->ekPubSize, info->ekPubSha256);
                        nvram_success = TRUE;
                    }
                    free(ek_pub_tpm2b);
                }
                tpm_flush_context(h_tbs_context, dynamic_ek_handle);
            }
        }
        Tbsip_Context_Close(h_tbs_context);
    }

    if (!nvram_success) {
        if (read_ncrypt_property_bytes(h_prov, NCRYPT_PCP_EKPUB_PROPERTY, &info->ekPub, &info->ekPubSize)) {
            sha256_hex(info->ekPub, info->ekPubSize, info->ekPubSha256);
        }
    }

    info->hasEkCertStore = TRUE;
    NCryptFreeObject(h_prov);
    return TRUE;
}

BOOL get_pcp_ek_cert_store(NCRYPT_PROV_HANDLE h_prov, HCERTSTORE* out_store) {
    HCERTSTORE h_store = NULL;
    DWORD size = sizeof(h_store);
    SECURITY_STATUS s;
    if (!h_prov || !out_store) return FALSE;
    *out_store = NULL;

    s = NCryptGetProperty(h_prov, NCRYPT_PCP_EKCERT_PROPERTY, (PBYTE)&h_store, sizeof(h_store), &size, 0);
    if (s != ERROR_SUCCESS || !h_store) return FALSE;

    *out_store = h_store;
    return TRUE;
}

static void load_certs_from_pcp_property_store(NCRYPT_PROV_HANDLE h_prov, LPCWSTR prop_name, HCERTSTORE h_store_to_add_to) {
    if (!h_prov || !prop_name || !h_store_to_add_to) return;
    HCERTSTORE h_pcp_store = NULL;
    DWORD cb_store = sizeof(h_pcp_store);
    SECURITY_STATUS s = NCryptGetProperty(h_prov, prop_name, (PBYTE)&h_pcp_store, sizeof(h_pcp_store), &cb_store, 0);
    if (s == ERROR_SUCCESS && h_pcp_store) {
        PCCERT_CONTEXT c = NULL;
        while ((c = CertEnumCertificatesInStore(h_pcp_store, c)) != NULL) {
            CertAddCertificateContextToStore(h_store_to_add_to, c, CERT_STORE_ADD_USE_EXISTING, NULL);
        }
        CertCloseStore(h_pcp_store, 0);
    }
}

static void load_pcp_intermediate_certs(HCERTSTORE store) {
    if (!store) return;
    NCRYPT_PROV_HANDLE h_prov = 0;
    if (NCryptOpenStorageProvider(&h_prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) == ERROR_SUCCESS) {
        load_certs_from_pcp_property_store(h_prov, L"PCP_RSA_EKNVCERT", store);
        load_certs_from_pcp_property_store(h_prov, L"PCP_ECC_EKNVCERT", store);
        load_certs_from_pcp_property_store(h_prov, L"PCP_EKNVCERT", store);
        load_certs_from_pcp_property_store(h_prov, L"PCP_INTERMEDIATE_CA_EKCERT", store);
        NCryptFreeObject(h_prov);
    }
}

static void load_certs_from_registry_recursive(HKEY h_key, HCERTSTORE store, WCHAR* sz_value_name, int depth) {
    DWORD dw_index = 0;
    DWORD cb_value_name = 16384;
    DWORD dw_type = 0;
    BYTE* lp_data = NULL;
    DWORD cb_data = 0;

    if (!h_key || !store || !sz_value_name || depth > 16) return;

    while (TRUE) {
        cb_value_name = 16384;
        cb_data = 0;
        LONG l_result = RegEnumValueW(h_key, dw_index, sz_value_name, &cb_value_name, NULL, &dw_type, NULL, &cb_data);
        if (l_result == ERROR_NO_MORE_ITEMS) break;

        if (l_result == ERROR_SUCCESS || l_result == ERROR_MORE_DATA) {
            if (dw_type == REG_BINARY && cb_data > 0 && cb_data <= 65536) {
                lp_data = (BYTE*)malloc(cb_data);
                if (lp_data) {
                    cb_value_name = 16384;
                    l_result = RegEnumValueW(h_key, dw_index, sz_value_name, &cb_value_name, NULL, &dw_type, lp_data, &cb_data);
                    if (l_result == ERROR_SUCCESS) {
                        add_all_certs_from_buffer(store, lp_data, cb_data);
                    }
                    free(lp_data);
                    lp_data = NULL;
                }
            }
        }
        dw_index++;
    }

    dw_index = 0;
    WCHAR sz_sub_key_name[256];
    while (TRUE) {
        DWORD cb_sub_key_name = _countof(sz_sub_key_name);
        LONG l_result = RegEnumKeyExW(h_key, dw_index, sz_sub_key_name, &cb_sub_key_name, NULL, NULL, NULL, NULL);
        if (l_result == ERROR_NO_MORE_ITEMS) break;
        if (l_result == ERROR_SUCCESS) {
            HKEY h_sub_key = NULL;
            if (RegOpenKeyExW(h_key, sz_sub_key_name, 0, KEY_READ, &h_sub_key) == ERROR_SUCCESS) {
                load_certs_from_registry_recursive(h_sub_key, store, sz_value_name, depth + 1);
                RegCloseKey(h_sub_key);
            }
        }
        dw_index++;
    }
}

static void load_tpm_intermediate_certs_from_registry(HCERTSTORE store) {
    if (!store) return;
    HKEY h_key = NULL;
    WCHAR* sz_value_name = (WCHAR*)malloc(16384 * sizeof(WCHAR));
    if (!sz_value_name) return;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI\\Endorsement", 0, KEY_READ, &h_key) == ERROR_SUCCESS) {
        load_certs_from_registry_recursive(h_key, store, sz_value_name, 0);
        RegCloseKey(h_key);
    }
    free(sz_value_name);
}

static void import_system_store_to_candidate_store(LPCWSTR store_name, HCERTSTORE h_target) {
    HCERTSTORE h_sys = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, (HCRYPTPROV_LEGACY)NULL,
        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, store_name);
    if (h_sys) {
        PCCERT_CONTEXT c = NULL;
        while ((c = CertEnumCertificatesInStore(h_sys, c)) != NULL) {
            CertAddCertificateContextToStore(h_target, c, CERT_STORE_ADD_USE_EXISTING, NULL);
        }
        CertCloseStore(h_sys, 0);
    }
}

BOOL build_candidate_issuer_store(HCERTSTORE h_cab_store, HCERTSTORE h_ek_store, HCERTSTORE* out_store) {
    if (!out_store) return FALSE;
    *out_store = NULL;

    HCERTSTORE h_store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (!h_store) return FALSE;

    if (h_cab_store) {
        PCCERT_CONTEXT c = NULL;
        while ((c = CertEnumCertificatesInStore(h_cab_store, c)) != NULL) {
            CertAddCertificateContextToStore(h_store, c, CERT_STORE_ADD_ALWAYS, NULL);
        }
    }

    if (h_ek_store) {
        PCCERT_CONTEXT c = NULL;
        while ((c = CertEnumCertificatesInStore(h_ek_store, c)) != NULL) {
            CertAddCertificateContextToStore(h_store, c, CERT_STORE_ADD_USE_EXISTING, NULL);
        }
    }

    load_tpm_intermediate_certs_from_registry(h_store);
    load_pcp_intermediate_certs(h_store);

    import_system_store_to_candidate_store(L"CA", h_store);

    *out_store = h_store;
    return TRUE;
}

static BOOL tpm_query_pcr_allocations(TBS_HCONTEXT h_tbs_context, BOOL* out_sha1_supported, BOOL* out_sha1_alloc, BOOL* out_sha256_alloc) {
    if (out_sha1_supported) *out_sha1_supported = FALSE;
    if (out_sha1_alloc) *out_sha1_alloc = FALSE;
    if (out_sha256_alloc) *out_sha256_alloc = FALSE;
    if (!h_tbs_context) return FALSE;

    BYTE cmd[128];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_NO_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_GetCapability);
    write_32(&b, TPM_CAP_PCRS);
    write_32(&b, 0);
    write_32(&b, 16);
    patch_32(cmd, 2, b.write_pos);

    BYTE resp[4096];
    UINT32 resp_size = sizeof(resp);
    if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size) || resp_size < 19) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    read_16(&p); read_32(&p);
    if (read_32(&p) != 0) return FALSE;

    read_8(&p);
    if (read_32(&p) != TPM_CAP_PCRS) return FALSE;

    UINT32 count = read_32(&p);
    if (count > 16) count = 16;

    for (UINT32 i = 0; i < count; i++) {
        if (p.size - p.read_pos < 3) return FALSE;
        UINT16 hash_alg = read_16(&p);
        BYTE sz_select = read_8(&p);
        if (p.size - p.read_pos < sz_select) return FALSE;
        if (hash_alg == TPM_ALG_SHA1 && out_sha1_supported) {
            *out_sha1_supported = TRUE;
        }
        BOOL any_set = FALSE;
        for (BYTE j = 0; j < sz_select; j++) {
            if (read_8(&p) != 0) any_set = TRUE;
        }
        if (any_set) {
            if (hash_alg == TPM_ALG_SHA1 && out_sha1_alloc) *out_sha1_alloc = TRUE;
            if (hash_alg == TPM_ALG_SHA256 && out_sha256_alloc) *out_sha256_alloc = TRUE;
        }
    }
    return TRUE;
}

static BOOL tpm_query_command_implemented(TBS_HCONTEXT h_tbs_context, UINT32 cmd_code) {
    if (!h_tbs_context) return FALSE;

    BYTE cmd[128];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_NO_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_GetCapability);
    write_32(&b, TPM_CAP_COMMANDS);
    write_32(&b, cmd_code);
    write_32(&b, 1);
    patch_32(cmd, 2, b.write_pos);

    BYTE resp[512];
    UINT32 resp_size = sizeof(resp);
    if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size) || resp_size < 23) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    read_16(&p); read_32(&p);
    if (read_32(&p) != 0) return FALSE;

    read_8(&p);
    if (read_32(&p) != TPM_CAP_COMMANDS) return FALSE;
    UINT32 cnt = read_32(&p);
    if (cnt < 1 || p.size - p.read_pos < 4) return FALSE;
    UINT32 tpma_cc = read_32(&p);
    return ((tpma_cc & 0xFFFFU) == (cmd_code & 0xFFFFU) && (tpma_cc & 0x20000000U) == 0);
}

static BOOL tpm_get_capability_property(TBS_HCONTEXT h_tbs_context, UINT32 prop_id, UINT32* out_val) {
    if (!h_tbs_context || !out_val) return FALSE;
    *out_val = 0;

    BYTE cmd[128];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_NO_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_GetCapability);
    write_32(&b, TPM_CAP_TPM_PROPERTIES);
    write_32(&b, prop_id);
    write_32(&b, 1);
    patch_32(cmd, 2, b.write_pos);

    BYTE resp[512];
    UINT32 resp_size = sizeof(resp);
    if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size) || resp_size < 23) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    read_16(&p); read_32(&p);
    if (read_32(&p) != 0) return FALSE;

    read_8(&p);
    if (read_32(&p) != TPM_CAP_TPM_PROPERTIES) return FALSE;
    UINT32 cnt = read_32(&p);
    if (cnt < 1 || p.size - p.read_pos < 8) return FALSE;
    UINT32 returned_prop = read_32(&p);
    UINT32 val = read_32(&p);
    if (returned_prop != prop_id) return FALSE;
    *out_val = val;
    return TRUE;
}

static BOOL tpm_pcr_read_bank(TBS_HCONTEXT h_tbs_context, UINT16 hash_alg, BYTE out_pcrs[24][32], BOOL out_valid[24]) {
    if (!h_tbs_context || !out_pcrs || !out_valid) return FALSE;
    memset(out_valid, 0, sizeof(BOOL) * 24);

    BYTE rem0 = 0xFF;
    BYTE rem1 = 0xFF;
    int attempts = 0;
    while ((rem0 != 0 || rem1 != 0) && attempts++ < 16) {
        BYTE cmd[128];
        buf_builder b;
        init_builder(&b, cmd, sizeof(cmd));

        write_16(&b, TPM_ST_NO_SESSIONS);
        write_32(&b, 0);
        write_32(&b, TPM_CC_PCR_Read);
        write_32(&b, 1);
        write_16(&b, hash_alg);
        write_8(&b, 3);
        write_8(&b, rem0);
        write_8(&b, rem1);
        write_8(&b, 0x00);
        patch_32(cmd, 2, b.write_pos);

        BYTE resp[4096];
        UINT32 resp_size = sizeof(resp);
        if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size) || resp_size < 20) return FALSE;

        buf_parser p;
        init_parser(&p, resp, resp_size);
        read_16(&p); read_32(&p);
        if (read_32(&p) != 0) return FALSE;

        read_32(&p);
        UINT32 sel_count = read_32(&p);
        if (sel_count == 0 || sel_count > 8) return FALSE;

        BYTE ret0 = 0, ret1 = 0;
        for (UINT32 i = 0; i < sel_count; i++) {
            if (p.size - p.read_pos < 3) return FALSE;
            UINT16 alg = read_16(&p);
            BYTE sz = read_8(&p);
            if (p.size - p.read_pos < sz) return FALSE;
            for (BYTE j = 0; j < sz; j++) {
                BYTE b_val = read_8(&p);
                if (alg == hash_alg) {
                    if (j == 0) ret0 = b_val;
                    else if (j == 1) ret1 = b_val;
                }
            }
        }
        if (ret0 == 0 && ret1 == 0) break;

        UINT32 digest_count = read_32(&p);
        UINT16 expected_dsz = (hash_alg == TPM_ALG_SHA1) ? 20 : 32;
        UINT32 idx = 0;
        for (int bit = 0; bit < 8; bit++) {
            if (ret0 & (1U << bit)) {
                if (idx >= digest_count || p.size - p.read_pos < 2) return FALSE;
                UINT16 dsz = read_16(&p);
                if (dsz != expected_dsz || p.size - p.read_pos < dsz) return FALSE;
                read_buf(&p, out_pcrs[bit], dsz);
                out_valid[bit] = TRUE;
                rem0 &= (BYTE)~(1U << bit);
                idx++;
            }
        }
        for (int bit = 0; bit < 8; bit++) {
            if (ret1 & (1U << bit)) {
                if (idx >= digest_count || p.size - p.read_pos < 2) return FALSE;
                UINT16 dsz = read_16(&p);
                if (dsz != expected_dsz || p.size - p.read_pos < dsz) return FALSE;
                read_buf(&p, out_pcrs[8 + bit], dsz);
                out_valid[8 + bit] = TRUE;
                rem1 &= (BYTE)~(1U << bit);
                idx++;
            }
        }
    }

    for (int bit = 0; bit < 16; bit++) {
        if (out_valid[bit]) return TRUE;
    }
    return FALSE;
}

static BOOL tpm_quote_banks(
    TBS_HCONTEXT h_tbs_context,
    UINT32 ak_handle,
    const BYTE* nonce,
    UINT16 nonce_size,
    BOOL include_sha1,
    BYTE pcr_mask_byte0,
    BYTE pcr_mask_byte1,
    BYTE* out_attest,
    UINT16* out_attest_size,
    BYTE* out_sig,
    UINT16* out_sig_size)
{
    if (!h_tbs_context || ak_handle == 0 || !nonce || nonce_size == 0) return FALSE;
    if (out_attest_size) *out_attest_size = 0;
    if (out_sig_size) *out_sig_size = 0;

    BYTE cmd[1024];
    buf_builder b;
    init_builder(&b, cmd, sizeof(cmd));

    write_16(&b, TPM_ST_SESSIONS);
    write_32(&b, 0);
    write_32(&b, TPM_CC_Quote);
    write_32(&b, ak_handle);

    write_32(&b, 9);
    write_32(&b, TPM_RS_PW);
    write_16(&b, 0); write_8(&b, 0); write_16(&b, 0);

    write_2b(&b, nonce, nonce_size);
    write_16(&b, TPM_ALG_NULL);

    if (include_sha1) {
        write_32(&b, 2);
        write_16(&b, TPM_ALG_SHA1);
        write_8(&b, 3);
        write_8(&b, pcr_mask_byte0);
        write_8(&b, pcr_mask_byte1);
        write_8(&b, 0x00);

        write_16(&b, TPM_ALG_SHA256);
        write_8(&b, 3);
        write_8(&b, pcr_mask_byte0);
        write_8(&b, pcr_mask_byte1);
        write_8(&b, 0x00);
    }
    else {
        write_32(&b, 1);
        write_16(&b, TPM_ALG_SHA256);
        write_8(&b, 3);
        write_8(&b, pcr_mask_byte0);
        write_8(&b, pcr_mask_byte1);
        write_8(&b, 0x00);
    }

    patch_32(cmd, 2, b.write_pos);

    BYTE resp[4096];
    UINT32 resp_size = sizeof(resp);
    if (!send_tpm_command(h_tbs_context, cmd, b.write_pos, resp, &resp_size)) return FALSE;
    if (resp_size < 10) return FALSE;

    buf_parser p;
    init_parser(&p, resp, resp_size);
    UINT16 tag = read_16(&p);
    read_32(&p);
    if (read_32(&p) != 0) return FALSE;
    if (tag == TPM_ST_SESSIONS) read_32(&p);

    UINT16 attest_size = read_16(&p);
    if (attest_size == 0 || attest_size > 1024 || p.size - p.read_pos < attest_size) return FALSE;
    if (out_attest && out_attest_size) {
        memcpy(out_attest, p.buf + p.read_pos, attest_size);
        *out_attest_size = attest_size;
    }
    p.read_pos += attest_size;

    if (p.size - p.read_pos < 6) return FALSE;
    if (read_16(&p) != TPM_ALG_RSASSA || read_16(&p) != TPM_ALG_SHA256) return FALSE;

    UINT16 sig_size = read_16(&p);
    if (sig_size == 0 || sig_size > 512 || p.size - p.read_pos < sig_size) return FALSE;
    if (out_sig && out_sig_size) {
        memcpy(out_sig, p.buf + p.read_pos, sig_size);
        *out_sig_size = sig_size;
    }
    return TRUE;
}

static BOOL verify_quote_signature(const BYTE* attest_bytes, UINT16 attest_size, const BYTE* sig_bytes, UINT16 sig_size, const BYTE* ak_pub_tpm2b, DWORD ak_pub_tpm2b_size) {
    if (!attest_bytes || attest_size == 0 || !sig_bytes || sig_size == 0 || !ak_pub_tpm2b || ak_pub_tpm2b_size == 0) return FALSE;

    DWORD bcrypt_blob_size = 0;
    BYTE* bcrypt_blob = tpm_public_to_bcrypt_blob(ak_pub_tpm2b, ak_pub_tpm2b_size, &bcrypt_blob_size);
    if (!bcrypt_blob) return FALSE;

    BCRYPT_ALG_HANDLE h_rsa_alg = NULL;
    BCRYPT_KEY_HANDLE h_key = NULL;
    BYTE attest_hash[32];

    if (!calculate_sha256(attest_bytes, attest_size, attest_hash)) {
        free(bcrypt_blob);
        return FALSE;
    }

    if (BCryptOpenAlgorithmProvider(&h_rsa_alg, BCRYPT_RSA_ALGORITHM, NULL, 0) != STATUS_SUCCESS) {
        free(bcrypt_blob);
        return FALSE;
    }

    if (BCryptImportKeyPair(h_rsa_alg, NULL, BCRYPT_RSAPUBLIC_BLOB, &h_key, bcrypt_blob, bcrypt_blob_size, 0) != STATUS_SUCCESS) {
        BCryptCloseAlgorithmProvider(h_rsa_alg, 0);
        free(bcrypt_blob);
        return FALSE;
    }

    BCRYPT_PKCS1_PADDING_INFO pad_info = { 0 };
    pad_info.pszAlgId = BCRYPT_SHA256_ALGORITHM;

    NTSTATUS status = BCryptVerifySignature(h_key, &pad_info, attest_hash, sizeof(attest_hash), (PUCHAR)sig_bytes, sig_size, BCRYPT_PAD_PKCS1);

    BCryptDestroyKey(h_key);
    BCryptCloseAlgorithmProvider(h_rsa_alg, 0);
    free(bcrypt_blob);
    return (status == STATUS_SUCCESS);
}

typedef struct {
    UINT16 hashAlg;
    BYTE maskLen;
    BYTE masks[4];
} QUOTE_PCR_SEL;

static BOOL parse_and_verify_attest_structure_ex(
    const BYTE* attest_bytes, UINT16 attest_size,
    const BYTE* expected_nonce, UINT16 expected_nonce_size,
    const BYTE* expected_qn, UINT16 expected_qn_size,
    QUOTE_PCR_SEL out_sels[4],
    UINT32* out_sel_count,
    UINT32* out_reset_count,
    UINT32* out_restart_count,
    BYTE out_pcr_digest[32])
{
    if (!attest_bytes || attest_size < 37 || !expected_nonce || expected_nonce_size == 0 || !out_sel_count || !out_pcr_digest) return FALSE;
    *out_sel_count = 0;

    buf_parser p;
    init_parser(&p, attest_bytes, attest_size);

    if (read_32(&p) != 0xFF544347) return FALSE;
    if (read_16(&p) != 0x8018) return FALSE;

    UINT16 qualified_signer_size = read_16(&p);
    if (p.size - p.read_pos < qualified_signer_size) return FALSE;
    if (expected_qn && expected_qn_size > 0) {
        if (qualified_signer_size != expected_qn_size || memcmp(p.buf + p.read_pos, expected_qn, qualified_signer_size) != 0) {
            printf("[!] Quote verification failed: Qualified Signer mismatch.\n");
            return FALSE;
        }
    }
    p.read_pos += qualified_signer_size;

    UINT16 extra_data_size = read_16(&p);
    if (p.size - p.read_pos < extra_data_size) return FALSE;
    if (extra_data_size != expected_nonce_size || memcmp(p.buf + p.read_pos, expected_nonce, extra_data_size) != 0) {
        printf("[!] Quote verification failed: Nonce mismatch.\n");
        return FALSE;
    }
    p.read_pos += extra_data_size;

    if (p.size - p.read_pos < 25) return FALSE;
    UINT64 tpm_clock = read_64(&p);
    UINT32 reset_count = read_32(&p);
    UINT32 restart_count = read_32(&p);
    BYTE safe = read_8(&p);

    if (tpm_clock == 0 || safe != 1) {
        printf("[!] Quote rejected: TPM hardware clock is non-functional.\n");
        return FALSE;
    }
    if (out_reset_count) *out_reset_count = reset_count;
    if (out_restart_count) *out_restart_count = restart_count;

    read_64(&p);

    if (p.size - p.read_pos < 4) return FALSE;
    UINT32 sel_count = read_32(&p);
    if (sel_count == 0 || sel_count > 4) return FALSE;

    for (UINT32 i = 0; i < sel_count; i++) {
        if (p.size - p.read_pos < 3) return FALSE;
        UINT16 alg = read_16(&p);
        BYTE sz = read_8(&p);
        if (sz == 0 || sz > 4 || p.size - p.read_pos < sz) return FALSE;
        out_sels[i].hashAlg = alg;
        out_sels[i].maskLen = sz;
        for (BYTE j = 0; j < 4; j++) out_sels[i].masks[j] = 0;
        for (BYTE j = 0; j < sz; j++) {
            out_sels[i].masks[j] = read_8(&p);
        }
    }
    *out_sel_count = sel_count;

    if (p.size - p.read_pos < 2) return FALSE;
    UINT16 digest_size = read_16(&p);
    if (digest_size != 32 || p.size - p.read_pos != digest_size) return FALSE;

    read_buf(&p, out_pcr_digest, 32);
    return TRUE;
}

static BOOL tpm_quote_internal(
    TBS_HCONTEXT h_tbs_context,
    PCCERT_CONTEXT ek_cert,
    BOOL dual_bank_0_15,
    const BYTE* expected_pcr7_digest,
    TPM_QUOTE_VERIFICATION_RESULT* out_res,
    BOOL* out_legacy_verified)
{
    if (!h_tbs_context || !ek_cert) return FALSE;
    if (out_res) memset(out_res, 0, sizeof(*out_res));
    if (out_legacy_verified) *out_legacy_verified = FALSE;

    UINT32 ek_handle = 0;
    BOOL ek_is_transient = FALSE;
    UINT16 ek_name_alg = TPM_ALG_SHA256;
    UINT16 ek_sym_bits = 128;

    if (!tpm_acquire_ek_handle_for_cert(h_tbs_context, ek_cert, &ek_handle, &ek_is_transient, &ek_name_alg, &ek_sym_bits)) {
        return FALSE;
    }

    UINT32 ak_handle = 0;
    if (!tpm_create_primary_ak(h_tbs_context, &ak_handle)) {
        if (ek_is_transient) tpm_flush_context(h_tbs_context, ek_handle);
        return FALSE;
    }

    BYTE* ak_pub_tpm2b = NULL;
    DWORD ak_pub_tpm2b_size = 0;
    if (!tpm_read_public_area(h_tbs_context, ak_handle, &ak_pub_tpm2b, &ak_pub_tpm2b_size)) {
        tpm_flush_context(h_tbs_context, ak_handle);
        if (ek_is_transient) tpm_flush_context(h_tbs_context, ek_handle);
        return FALSE;
    }

    BYTE reported_ak_name[128];
    UINT16 reported_ak_name_size = 0;
    BYTE reported_ak_qn[128];
    UINT16 reported_ak_qn_size = 0;
    if (!tpm_read_public(h_tbs_context, ak_handle, reported_ak_name, &reported_ak_name_size, reported_ak_qn, &reported_ak_qn_size)) {
        free(ak_pub_tpm2b);
        tpm_flush_context(h_tbs_context, ak_handle);
        if (ek_is_transient) tpm_flush_context(h_tbs_context, ek_handle);
        return FALSE;
    }

    BYTE computed_ak_name[34];
    BYTE expected_ak_qn[34];
    if (!validate_and_compute_ak_names(ak_pub_tpm2b, ak_pub_tpm2b_size, reported_ak_name, reported_ak_name_size, reported_ak_qn, reported_ak_qn_size, computed_ak_name, expected_ak_qn)) {
        free(ak_pub_tpm2b);
        tpm_flush_context(h_tbs_context, ak_handle);
        if (ek_is_transient) tpm_flush_context(h_tbs_context, ek_handle);
        return FALSE;
    }

    BYTE decrypted_secret[32];
    if (!execute_possession_challenge(h_tbs_context, ek_cert, ek_handle, ek_name_alg, ek_sym_bits, ak_handle, computed_ak_name, sizeof(computed_ak_name), decrypted_secret)) {
        free(ak_pub_tpm2b);
        tpm_flush_context(h_tbs_context, ak_handle);
        if (ek_is_transient) tpm_flush_context(h_tbs_context, ek_handle);
        return FALSE;
    }

    BYTE client_nonce[32];
    if (BCryptGenRandom(NULL, client_nonce, sizeof(client_nonce), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != STATUS_SUCCESS) {
        SecureZeroMemory(decrypted_secret, sizeof(decrypted_secret));
        free(ak_pub_tpm2b);
        tpm_flush_context(h_tbs_context, ak_handle);
        if (ek_is_transient) tpm_flush_context(h_tbs_context, ek_handle);
        return FALSE;
    }

    BYTE nonce_binding_input[64];
    memcpy(nonce_binding_input, client_nonce, 32);
    memcpy(nonce_binding_input + 32, decrypted_secret, 32);
    SecureZeroMemory(decrypted_secret, sizeof(decrypted_secret));

    BYTE bound_quote_nonce[32];
    calculate_sha256(nonce_binding_input, sizeof(nonce_binding_input), bound_quote_nonce);
    SecureZeroMemory(nonce_binding_input, sizeof(nonce_binding_input));

    BOOL sha1_supported = FALSE, sha1_alloc = FALSE, sha256_alloc = FALSE;
    tpm_query_pcr_allocations(h_tbs_context, &sha1_supported, &sha1_alloc, &sha256_alloc);

    BYTE hw_sha1_tmp[24][32] = { 0 };
    BOOL hw_sha1_valid[24] = { 0 };
    BYTE hw_sha256_tmp[24][32] = { 0 };
    BOOL hw_sha256_valid[24] = { 0 };
    BOOL sha1_readable = FALSE;
    BOOL sha256_readable = FALSE;

    if (dual_bank_0_15) {
        sha1_readable = tpm_pcr_read_bank(h_tbs_context, TPM_ALG_SHA1, hw_sha1_tmp, hw_sha1_valid);
        sha256_readable = tpm_pcr_read_bank(h_tbs_context, TPM_ALG_SHA256, hw_sha256_tmp, hw_sha256_valid);
        if (out_res) {
            UINT32 perm_flags = 0, sc_flags = 0;
            out_res->sha1SupportedInTpm = sha1_supported;
            out_res->sha1AllocatedInTpm = sha1_alloc;
            out_res->sha256AllocatedInTpm = sha256_alloc;
            out_res->sha1ReadableViaPcrRead = sha1_readable;
            out_res->pcrAllocateImplemented = tpm_query_command_implemented(h_tbs_context, TPM_CC_PCR_Allocate);
            if (tpm_get_capability_property(h_tbs_context, TPM_PT_PERMANENT, &perm_flags)) {
                out_res->hasPermanentFlags = TRUE;
                out_res->tpmPermanentFlags = perm_flags;
            }
            if (tpm_get_capability_property(h_tbs_context, TPM_PT_STARTUP_CLEAR, &sc_flags)) {
                out_res->hasStartupClearFlags = TRUE;
                out_res->tpmStartupClearFlags = sc_flags;
            }
            for (int p = 0; p < 24; p++) {
                if (hw_sha1_valid[p]) {
                    memcpy(out_res->hwSha1[p], hw_sha1_tmp[p], 20);
                    out_res->hwSha1Valid[p] = TRUE;
                }
                if (hw_sha256_valid[p]) {
                    memcpy(out_res->hwSha256[p], hw_sha256_tmp[p], 32);
                    out_res->hwSha256Valid[p] = TRUE;
                }
            }
        }
    }

    BOOL want_sha1_quote = dual_bank_0_15 && (sha1_alloc || sha1_readable);
    BYTE pcr_mask0 = dual_bank_0_15 ? 0xFF : 0x80;
    BYTE pcr_mask1 = dual_bank_0_15 ? 0xFF : 0x00;

    BYTE attest_bytes[1024];
    UINT16 attest_size = 0;
    BYTE sig_bytes[512];
    UINT16 sig_size = 0;

    if (!tpm_quote_banks(h_tbs_context, ak_handle, bound_quote_nonce, sizeof(bound_quote_nonce), want_sha1_quote, pcr_mask0, pcr_mask1, attest_bytes, &attest_size, sig_bytes, &sig_size)) {
        if (want_sha1_quote) {
            if (tpm_quote_banks(h_tbs_context, ak_handle, bound_quote_nonce, sizeof(bound_quote_nonce), FALSE, pcr_mask0, pcr_mask1, attest_bytes, &attest_size, sig_bytes, &sig_size)) {
                if (out_res) out_res->sha1RefusedInQuote = TRUE;
            }
        }
        free(ak_pub_tpm2b);
        tpm_flush_context(h_tbs_context, ak_handle);
        if (ek_is_transient) tpm_flush_context(h_tbs_context, ek_handle);
        return (out_res && out_res->sha1RefusedInQuote) ? TRUE : FALSE;
    }

    tpm_flush_context(h_tbs_context, ak_handle);

    if (!verify_quote_signature(attest_bytes, attest_size, sig_bytes, sig_size, ak_pub_tpm2b, ak_pub_tpm2b_size)) {
        free(ak_pub_tpm2b);
        if (ek_is_transient) tpm_flush_context(h_tbs_context, ek_handle);
        return FALSE;
    }
    free(ak_pub_tpm2b);

    QUOTE_PCR_SEL sels[4] = { 0 };
    UINT32 sel_count = 0;
    UINT32 reset_count = 0, restart_count = 0;
    BYTE signed_pcr_digest[32];
    if (!parse_and_verify_attest_structure_ex(attest_bytes, attest_size, bound_quote_nonce, sizeof(bound_quote_nonce), expected_ak_qn, sizeof(expected_ak_qn), sels, &sel_count, &reset_count, &restart_count, signed_pcr_digest)) {
        if (ek_is_transient) tpm_flush_context(h_tbs_context, ek_handle);
        return FALSE;
    }

    if (out_res) {
        out_res->quoteSignatureValid = TRUE;
        out_res->quoteResetCount = reset_count;
        out_res->quoteRestartCount = restart_count;
    }

    if (!dual_bank_0_15) {
        if (sel_count == 1 && sels[0].hashAlg == TPM_ALG_SHA256 && sels[0].maskLen >= 1 && sels[0].masks[0] == 0x80 &&
            sels[0].masks[1] == 0 && sels[0].masks[2] == 0 && sels[0].masks[3] == 0 &&
            expected_pcr7_digest && out_legacy_verified) {
            *out_legacy_verified = (memcmp(signed_pcr_digest, expected_pcr7_digest, 32) == 0);
        }
    }
    else if (out_res) {
        BYTE concat_buf[1536] = { 0 };
        UINT32 concat_off = 0;
        BOOL has_sha1_in_quote = FALSE;
        BOOL has_sha256_in_quote = FALSE;
        BOOL hw_complete = TRUE;
        UINT32 expected_sel_count = want_sha1_quote ? 2U : 1U;

        if (sel_count != expected_sel_count) {
            hw_complete = FALSE;
        }

        for (UINT32 s = 0; s < sel_count && hw_complete; s++) {
            for (BYTE j = 2; j < sels[s].maskLen; j++) {
                if (sels[s].masks[j] != 0) {
                    hw_complete = FALSE;
                    break;
                }
            }
            if (!hw_complete) break;

            if (sels[s].hashAlg == TPM_ALG_SHA1) {
                if (has_sha1_in_quote) { hw_complete = FALSE; break; }
                has_sha1_in_quote = (sels[s].maskLen >= 2 && sels[s].masks[0] == 0xFF && sels[s].masks[1] == 0xFF);
                BYTE bytes_to_scan = (sels[s].maskLen < 2) ? sels[s].maskLen : 2;
                for (BYTE j = 0; j < bytes_to_scan && hw_complete; j++) {
                    for (int bit = 0; bit < 8; bit++) {
                        if (sels[s].masks[j] & (1U << bit)) {
                            int pcr = (int)j * 8 + bit;
                            if (!hw_sha1_valid[pcr] || concat_off + 20 > sizeof(concat_buf)) { hw_complete = FALSE; break; }
                            memcpy(concat_buf + concat_off, hw_sha1_tmp[pcr], 20);
                            concat_off += 20;
                        }
                    }
                }
            }
            else if (sels[s].hashAlg == TPM_ALG_SHA256) {
                if (has_sha256_in_quote) { hw_complete = FALSE; break; }
                has_sha256_in_quote = (sels[s].maskLen >= 2 && sels[s].masks[0] == 0xFF && sels[s].masks[1] == 0xFF);
                BYTE bytes_to_scan = (sels[s].maskLen < 2) ? sels[s].maskLen : 2;
                for (BYTE j = 0; j < bytes_to_scan && hw_complete; j++) {
                    for (int bit = 0; bit < 8; bit++) {
                        if (sels[s].masks[j] & (1U << bit)) {
                            int pcr = (int)j * 8 + bit;
                            if (!hw_sha256_valid[pcr] || concat_off + 32 > sizeof(concat_buf)) { hw_complete = FALSE; break; }
                            memcpy(concat_buf + concat_off, hw_sha256_tmp[pcr], 32);
                            concat_off += 32;
                        }
                    }
                }
            }
            else {
                hw_complete = FALSE;
                break;
            }
        }

        out_res->sha1Quoted = has_sha1_in_quote;
        out_res->sha256Quoted = has_sha256_in_quote;

        if (want_sha1_quote && !has_sha1_in_quote) {
            out_res->sha1RefusedInQuote = TRUE;
        }

        if (hw_complete && concat_off > 0) {
            BYTE expected_hw_digest[32];
            if (calculate_sha256(concat_buf, concat_off, expected_hw_digest)) {
                out_res->quoteMatchesHardwarePcrs = (memcmp(signed_pcr_digest, expected_hw_digest, 32) == 0);
            }
        }
        if (!sha256_readable || !has_sha256_in_quote) {
            out_res->quoteMatchesHardwarePcrs = FALSE;
        }
    }

    if (ek_is_transient) {
        tpm_flush_context(h_tbs_context, ek_handle);
    }
    return TRUE;
}

BOOL tpm_generate_quote_and_verify(TBS_HCONTEXT h_tbs_context, PCCERT_CONTEXT ek_cert, const BYTE* expected_pcr_digest, BOOL* out_quote_verified) {
    return tpm_quote_internal(h_tbs_context, ek_cert, FALSE, expected_pcr_digest, NULL, out_quote_verified);
}

BOOL tpm_quote_and_read_pcrs_0_7(TBS_HCONTEXT h_tbs_context, PCCERT_CONTEXT ek_cert, TPM_QUOTE_VERIFICATION_RESULT* out_res) {
    return tpm_quote_internal(h_tbs_context, ek_cert, TRUE, NULL, out_res, NULL);
}

BOOL tpm_quote_and_read_pcrs_0_15(TBS_HCONTEXT h_tbs_context, PCCERT_CONTEXT ek_cert, TPM_QUOTE_VERIFICATION_RESULT* out_res) {
    return tpm_quote_internal(h_tbs_context, ek_cert, TRUE, NULL, out_res, NULL);
}

static void append_u32_be_chars(char* dst, size_t dst_cap, UINT32 val) {
    size_t len = strlen(dst);
    for (int s = 24; s >= 0 && len + 1 < dst_cap; s -= 8) {
        char ch = (char)((val >> s) & 0xFF);
        if (ch >= 0x20 && ch <= 0x7E) {
            dst[len++] = ch;
        }
    }
    dst[len] = '\0';
}

static void check_pnp_tpm_registry_ids(TPM_HARDWARE_IDENTITY* out_id) {
    HKEY h_enum = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\TPM\\Enum", 0, KEY_READ, &h_enum) != ERROR_SUCCESS) {
        return;
    }

    DWORD count = 1;
    DWORD cb_cnt = sizeof(count);
    DWORD dw_type = 0;
    if (RegQueryValueExW(h_enum, L"Count", NULL, &dw_type, (LPBYTE)&count, &cb_cnt) != ERROR_SUCCESS || dw_type != REG_DWORD || count == 0) {
        count = 1;
    }
    if (count > 8) count = 8;

    for (DWORD idx = 0; idx < count; idx++) {
        WCHAR val_name[16];
        StringCchPrintfW(val_name, _countof(val_name), L"%u", idx);

        WCHAR inst_path[512] = { 0 };
        DWORD cb_inst = sizeof(inst_path) - sizeof(WCHAR);
        if (RegQueryValueExW(h_enum, val_name, NULL, &dw_type, (LPBYTE)inst_path, &cb_inst) == ERROR_SUCCESS &&
            (dw_type == REG_SZ || dw_type == REG_EXPAND_SZ) && inst_path[0]) {

            WCHAR dev_key_path[768];
            StringCchPrintfW(dev_key_path, _countof(dev_key_path), L"SYSTEM\\CurrentControlSet\\Enum\\%s", inst_path);

            HKEY h_dev = NULL;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, dev_key_path, 0, KEY_READ, &h_dev) == ERROR_SUCCESS) {
                const wchar_t* val_names[2] = { L"HardwareID", L"CompatibleIDs" };
                for (int v = 0; v < 2; v++) {
                    WCHAR multi[1024] = { 0 };
                    DWORD cb_multi = sizeof(multi) - 2 * sizeof(WCHAR);
                    if (RegQueryValueExW(h_dev, val_names[v], NULL, &dw_type, (LPBYTE)multi, &cb_multi) == ERROR_SUCCESS &&
                        (dw_type == REG_MULTI_SZ || dw_type == REG_SZ)) {
                        for (WCHAR* p = multi; *p; p += wcslen(p) + 1) {
                            char ansi[256] = { 0 };
                            WideCharToMultiByte(CP_UTF8, 0, p, -1, ansi, sizeof(ansi), NULL, NULL);
                            if (ansi[0]) {
                                if (out_id->pnpHardwareIds[0]) StringCchCatA(out_id->pnpHardwareIds, sizeof(out_id->pnpHardwareIds), "; ");
                                StringCchCatA(out_id->pnpHardwareIds, sizeof(out_id->pnpHardwareIds), ansi);

                                if (strstr(ansi, "NTC") || strstr(ansi, "NPCT") ||
                                    strstr(ansi, "IFX") || strstr(ansi, "INFC") || strstr(ansi, "SLB96") ||
                                    strstr(ansi, "SMO") || strstr(ansi, "STM") ||
                                    strstr(ansi, "ATML") || strstr(ansi, "WEC") ||
                                    strstr(ansi, "NSZ") || strstr(ansi, "PNP0C31")) {
                                    out_id->pnpDiscreteIndicator = TRUE;
                                }
                            }
                            if (dw_type == REG_SZ) break;
                        }
                    }
                }
                RegCloseKey(h_dev);
            }
        }
    }
    RegCloseKey(h_enum);
}

BOOL tpm_read_hardware_identity(TPM_HARDWARE_IDENTITY* out_id) {
    if (!out_id) return FALSE;
    memset(out_id, 0, sizeof(*out_id));

    TBS_CONTEXT_PARAMS2 params = { 0 };
    params.version = TBS_CONTEXT_VERSION_TWO;
    params.includeTpm20 = 1;
    TBS_HCONTEXT h_tbs = 0;

    if (Tbsi_Context_Create((PCTBS_CONTEXT_PARAMS)&params, &h_tbs) == TBS_SUCCESS) {
        UINT32 mfg = 0, vtype = 0;
        if (tpm_get_capability_property(h_tbs, TPM_PT_MANUFACTURER, &mfg)) {
            out_id->hasDirectCap = TRUE;
            out_id->manufacturerId = mfg;
            out_id->manufacturerIdText[0] = (char)((mfg >> 24) & 0xFF);
            out_id->manufacturerIdText[1] = (char)((mfg >> 16) & 0xFF);
            out_id->manufacturerIdText[2] = (char)((mfg >> 8) & 0xFF);
            out_id->manufacturerIdText[3] = (char)(mfg & 0xFF);
            out_id->manufacturerIdText[4] = '\0';
            for (int k = 0; k < 4; k++) {
                if (out_id->manufacturerIdText[k] == '\0') out_id->manufacturerIdText[k] = ' ';
            }
            for (int k = 3; k >= 0 && out_id->manufacturerIdText[k] == ' '; k--) {
                out_id->manufacturerIdText[k] = '\0';
            }
        }
        for (UINT32 p = TPM_PT_VENDOR_STRING_1; p <= TPM_PT_VENDOR_STRING_4; p++) {
            UINT32 vs = 0;
            if (tpm_get_capability_property(h_tbs, p, &vs)) {
                append_u32_be_chars(out_id->vendorString, sizeof(out_id->vendorString), vs);
            }
        }
        if (tpm_get_capability_property(h_tbs, TPM_PT_VENDOR_TPM_TYPE, &vtype)) {
            out_id->vendorTpmType = vtype;
        }
        Tbsip_Context_Close(h_tbs);
    }

    const DWORD acpi_sig = 0x41435049;
    const DWORD tpm2_sig = 0x324D5054;
    UINT tbl_sz = GetSystemFirmwareTable(acpi_sig, tpm2_sig, NULL, 0);
    if (tbl_sz >= 52 && tbl_sz <= 4096) {
        BYTE* tbl = (BYTE*)malloc(tbl_sz);
        if (tbl) {
            if (GetSystemFirmwareTable(acpi_sig, tpm2_sig, tbl, tbl_sz) >= 52 &&
                memcmp(tbl, "TPM2", 4) == 0) {
                out_id->hasAcpiTpm2Table = TRUE;
                memcpy(&out_id->acpiPlatformClass, tbl + 36, 2);
                memcpy(&out_id->acpiStartMethod, tbl + 48, 4);
            }
            free(tbl);
        }
    }

    const DWORD tcpa_sig = 0x41504354;
    UINT tcpa_sz = GetSystemFirmwareTable(acpi_sig, tcpa_sig, NULL, 0);
    if (tcpa_sz >= 50 && tcpa_sz <= 4096) {
        BYTE* tcpa = (BYTE*)malloc(tcpa_sz);
        if (tcpa) {
            if (GetSystemFirmwareTable(acpi_sig, tcpa_sig, tcpa, tcpa_sz) >= 50 &&
                memcmp(tcpa, "TCPA", 4) == 0) {
                out_id->hasAcpiTcpaTable = TRUE;
                UINT16 pclass = 0;
                memcpy(&pclass, tcpa + 36, 2);
                if (pclass == 0) {
                    UINT32 laml = 0;
                    UINT64 lasa = 0;
                    memcpy(&laml, tcpa + 38, 4);
                    memcpy(&lasa, tcpa + 42, 8);
                    out_id->acpiTcpaLaml = laml;
                    out_id->acpiTcpaLasa = lasa;
                }
            }
            free(tcpa);
        }
    }

    check_pnp_tpm_registry_ids(out_id);
    return (out_id->hasDirectCap || out_id->hasAcpiTpm2Table);
}