#include "tpm.h"

BOOL ends_with_i(const char* s, const char* suffix) {
    if (!s || !suffix) return FALSE;
    size_t ls = strlen(s);
    size_t lt = strlen(suffix);
    if (lt > ls) return FALSE;
    return _stricmp(s + (ls - lt), suffix) == 0;
}

const char* basename_a(const char* path) {
    if (!path) return "";
    const char* p1 = strrchr(path, '\\');
    const char* p2 = strrchr(path, '/');
    const char* p = (p1 && p2) ? (p1 > p2 ? p1 : p2) : (p1 ? p1 : p2);
    return p ? p + 1 : path;
}

const char* ext_a(const char* path) {
    if (!path) return "";
    const char* b = basename_a(path);
    const char* dot = strrchr(b, '.');
    return dot ? dot + 1 : "";
}

BOOL is_cert_file_name(const char* path) {
    if (!path) return FALSE;
    const char* e = ext_a(path);
    return (_stricmp(e, "cer") == 0) || (_stricmp(e, "crt") == 0) ||
        (_stricmp(e, "der") == 0) || (_stricmp(e, "pem") == 0);
}

void free_filebuf(FILEBUF* f) {
    if (!f) return;
    free(f->name);
    free(f->data);
    memset(f, 0, sizeof(*f));
}

void free_filelist(FILELIST* list) {
    if (!list) return;
    if (list->items) {
        for (size_t i = 0; i < list->count; ++i) {
            free_filebuf(&list->items[i]);
        }
        free(list->items);
    }
    memset(list, 0, sizeof(*list));
}

BOOL filelist_push(FILELIST* list, const char* name, const BYTE* data, DWORD size) {
    if (!list || !name || (!data && size != 0)) return FALSE;

    if (list->count >= list->cap) {
        if (list->cap > (SIZE_MAX / 2) / sizeof(FILEBUF)) return FALSE;
        size_t newcap = list->cap ? list->cap * 2 : 32;
        FILEBUF* p = (FILEBUF*)realloc(list->items, newcap * sizeof(FILEBUF));
        if (!p) return FALSE;
        memset(p + list->cap, 0, (newcap - list->cap) * sizeof(FILEBUF));
        list->items = p;
        list->cap = newcap;
    }

    FILEBUF* out = &list->items[list->count];
    out->name = _strdup(name);
    if (!out->name) return FALSE;

    out->data = (BYTE*)malloc(size ? size : 1);
    if (!out->data) {
        free(out->name);
        out->name = NULL;
        return FALSE;
    }

    if (size && data) {
        memcpy(out->data, data, size);
    }
    out->size = size;
    out->cap = size ? size : 1;
    list->count++;
    return TRUE;
}

void free_wstringlist(WSTRINGLIST* list) {
    if (!list) return;
    if (list->items) {
        for (size_t i = 0; i < list->count; ++i) {
            free(list->items[i]);
        }
        free(list->items);
    }
    memset(list, 0, sizeof(*list));
}

BOOL wstringlist_contains(const WSTRINGLIST* list, const WCHAR* s) {
    if (!list || !s || !list->items) return FALSE;
    for (size_t i = 0; i < list->count; ++i) {
        if (list->items[i] && _wcsicmp(list->items[i], s) == 0) return TRUE;
    }
    return FALSE;
}

BOOL wstringlist_push(WSTRINGLIST* list, const WCHAR* s) {
    if (!list || !s || !s[0]) return FALSE;
    if (wstringlist_contains(list, s)) return TRUE;

    WCHAR* copy = _wcsdup(s);
    if (!copy) return FALSE;

    if (list->count >= list->cap) {
        if (list->cap > (SIZE_MAX / 2) / sizeof(WCHAR*)) {
            free(copy);
            return FALSE;
        }
        size_t newcap = list->cap ? list->cap * 2 : 8;
        WCHAR** p = (WCHAR**)realloc(list->items, newcap * sizeof(WCHAR*));
        if (!p) {
            free(copy);
            return FALSE;
        }
        list->items = p;
        list->cap = newcap;
    }

    list->items[list->count++] = copy;
    return TRUE;
}

BOOL url_is_http(const WCHAR* url) {
    return url && ((_wcsnicmp(url, L"http://", 7) == 0) || (_wcsnicmp(url, L"https://", 8) == 0));
}

BOOL extract_aia_ca_issuers(PCCERT_CONTEXT cert, WSTRINGLIST* urls) {
    if (!cert || !cert->pCertInfo || !urls) return FALSE;

    PCERT_EXTENSION ext = CertFindExtension(szOID_AUTHORITY_INFO_ACCESS,
        cert->pCertInfo->cExtension,
        cert->pCertInfo->rgExtension);
    if (!ext || !ext->Value.pbData || ext->Value.cbData == 0) return TRUE;

    DWORD cb = 0;
    PCERT_AUTHORITY_INFO_ACCESS aia = NULL;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        X509_AUTHORITY_INFO_ACCESS,
        ext->Value.pbData,
        ext->Value.cbData,
        CRYPT_DECODE_ALLOC_FLAG,
        NULL,
        &aia,
        &cb)) {
        return FALSE;
    }

    if (aia) {
        for (DWORD i = 0; i < aia->cAccDescr; ++i) {
            CERT_ACCESS_DESCRIPTION* ad = &aia->rgAccDescr[i];
            if (ad->pszAccessMethod &&
                strcmp(ad->pszAccessMethod, szOID_PKIX_CA_ISSUERS) == 0 &&
                ad->AccessLocation.dwAltNameChoice == CERT_ALT_NAME_URL &&
                ad->AccessLocation.pwszURL) {
                if (url_is_http(ad->AccessLocation.pwszURL)) {
                    wstringlist_push(urls, ad->AccessLocation.pwszURL);
                }
            }
        }
        LocalFree(aia);
    }
    return TRUE;
}

void print_last_error(const char* what) {
    DWORD e = GetLastError();
    fprintf(stderr, "%s failed: %lu\n", what ? what : "Operation", (unsigned long)e);
}

BOOL is_pem_data(const BYTE* data, DWORD size) {
    const char prefix[] = "-----BEGIN";
    DWORD offset = 0;
    if (!data || size < sizeof(prefix) - 1) return FALSE;
    if (size >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) {
        offset = 3;
    }
    while (offset < size && (data[offset] == ' ' || data[offset] == '\r' ||
        data[offset] == '\n' || data[offset] == '\t')) {
        offset++;
    }
    if ((unsigned long long)(size) - offset < sizeof(prefix) - 1) return FALSE;
    return memcmp(data + offset, prefix, sizeof(prefix) - 1) == 0;
}

BOOL base64_decode_alloc(const char* s, BYTE** out, DWORD* outSize) {
    if (!s || !out || !outSize) return FALSE;
    *out = NULL;
    *outSize = 0;

    DWORD needed = 0;
    if (!CryptStringToBinaryA(s, 0, CRYPT_STRING_BASE64_ANY, NULL, &needed, NULL, NULL) || needed == 0) {
        return FALSE;
    }
    *out = (BYTE*)malloc(needed);
    if (!*out) return FALSE;

    if (!CryptStringToBinaryA(s, 0, CRYPT_STRING_BASE64_ANY, *out, &needed, NULL, NULL)) {
        free(*out);
        *out = NULL;
        return FALSE;
    }
    *outSize = needed;
    return TRUE;
}

BOOL parse_certs_from_extracted_files(HCERTSTORE* outStore) {
    if (!outStore) return FALSE;
    *outStore = NULL;

    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (!store) return FALSE;

    if (g_extracted.items) {
        for (size_t i = 0; i < g_extracted.count; ++i) {
            FILEBUF* f = &g_extracted.items[i];
            if (!f || !f->data || f->size == 0) continue;
            add_all_certs_from_buffer(store, f->data, f->size);
        }
    }
    *outStore = store;
    return TRUE;
}

BOOL cert_equals(PCCERT_CONTEXT a, PCCERT_CONTEXT b) {
    if (!a || !b) return FALSE;
    if (a == b) return TRUE;
    if (a->cbCertEncoded != b->cbCertEncoded) return FALSE;
    if (a->cbCertEncoded == 0) return TRUE;
    if (!a->pbCertEncoded || !b->pbCertEncoded) return FALSE;
    return memcmp(a->pbCertEncoded, b->pbCertEncoded, a->cbCertEncoded) == 0;
}

BOOL store_contains_cert_exact(HCERTSTORE store, PCCERT_CONTEXT cert) {
    if (!store || !cert) return FALSE;
    PCCERT_CONTEXT c = NULL;
    while ((c = CertEnumCertificatesInStore(store, c)) != NULL) {
        if (cert_equals(c, cert)) {
            CertFreeCertificateContext(c);
            return TRUE;
        }
    }
    return FALSE;
}

BOOL cert_signature_validates_against_issuer(PCCERT_CONTEXT subject, PCCERT_CONTEXT issuer) {
    if (!subject || !issuer) return FALSE;
    return CryptVerifyCertificateSignatureEx(
        0,
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT,
        (void*)subject,
        CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT,
        (void*)issuer,
        0,
        NULL);
}

BOOL cert_is_self_signed(PCCERT_CONTEXT cert) {
    return (cert && cert->pCertInfo &&
        CertCompareCertificateName(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            &cert->pCertInfo->Subject,
            &cert->pCertInfo->Issuer) &&
        cert_signature_validates_against_issuer(cert, cert));
}

BOOL cert_is_trusted_root(PCCERT_CONTEXT cert, HCERTSTORE hRoots) {
    if (!cert) return FALSE;
    if (hRoots && store_contains_cert_exact(hRoots, cert)) return TRUE;

    HCERTSTORE hSysRoot = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, (HCRYPTPROV_LEGACY)NULL,
        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"ROOT");
    if (hSysRoot) {
        BOOL in_sys = store_contains_cert_exact(hSysRoot, cert);
        CertCloseStore(hSysRoot, 0);
        if (in_sys) return TRUE;
    }
    return FALSE;
}

BOOL blob_equals(const CRYPT_DATA_BLOB* a, const CRYPT_DATA_BLOB* b) {
    if (!a || !b) return FALSE;
    if (a->cbData != b->cbData) return FALSE;
    if (a->cbData == 0) return TRUE;
    if (!a->pbData || !b->pbData) return FALSE;
    return memcmp(a->pbData, b->pbData, a->cbData) == 0;
}

BOOL get_cert_subject_key_identifier(PCCERT_CONTEXT cert, CRYPT_DATA_BLOB* out) {
    if (!out) return FALSE;
    out->pbData = NULL;
    out->cbData = 0;
    if (!cert || !cert->pCertInfo) return FALSE;

    PCERT_EXTENSION ext = CertFindExtension(szOID_SUBJECT_KEY_IDENTIFIER,
        cert->pCertInfo->cExtension,
        cert->pCertInfo->rgExtension);
    if (ext && ext->Value.pbData && ext->Value.cbData > 0) {
        PCRYPT_DATA_BLOB skiBlob = NULL;
        DWORD cb = 0;
        if (CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            szOID_SUBJECT_KEY_IDENTIFIER,
            ext->Value.pbData,
            ext->Value.cbData,
            CRYPT_DECODE_ALLOC_FLAG,
            NULL,
            &skiBlob,
            &cb)) {
            if (skiBlob && skiBlob->cbData > 0 && skiBlob->pbData) {
                out->pbData = (BYTE*)malloc(skiBlob->cbData);
                if (out->pbData) {
                    memcpy(out->pbData, skiBlob->pbData, skiBlob->cbData);
                    out->cbData = skiBlob->cbData;
                    LocalFree(skiBlob);
                    return TRUE;
                }
            }
            if (skiBlob) LocalFree(skiBlob);
        }
    }
    return FALSE;
}

BOOL get_cert_authority_key_identifier(PCCERT_CONTEXT cert, CRYPT_DATA_BLOB* out) {
    if (!out) return FALSE;
    out->pbData = NULL;
    out->cbData = 0;
    if (!cert || !cert->pCertInfo) return FALSE;

    PCERT_EXTENSION ext = CertFindExtension(szOID_AUTHORITY_KEY_IDENTIFIER2,
        cert->pCertInfo->cExtension,
        cert->pCertInfo->rgExtension);
    if (ext && ext->Value.pbData && ext->Value.cbData > 0) {
        PCERT_AUTHORITY_KEY_ID2_INFO aki2 = NULL;
        DWORD cb = 0;
        if (CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            X509_AUTHORITY_KEY_ID2,
            ext->Value.pbData,
            ext->Value.cbData,
            CRYPT_DECODE_ALLOC_FLAG,
            NULL,
            &aki2,
            &cb)) {
            if (aki2 && aki2->KeyId.cbData > 0 && aki2->KeyId.pbData) {
                out->pbData = (BYTE*)malloc(aki2->KeyId.cbData);
                if (out->pbData) {
                    memcpy(out->pbData, aki2->KeyId.pbData, aki2->KeyId.cbData);
                    out->cbData = aki2->KeyId.cbData;
                    LocalFree(aki2);
                    return TRUE;
                }
            }
            if (aki2) LocalFree(aki2);
        }
    }
    return FALSE;
}

PCCERT_CONTEXT find_valid_issuer_in_store(HCERTSTORE store, PCCERT_CONTEXT subject) {
    if (!store || !subject) return NULL;
    PCCERT_CONTEXT c = NULL;

    while ((c = CertFindCertificateInStore(store,
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        0,
        CERT_FIND_ISSUER_OF,
        subject,
        c)) != NULL) {
        if (cert_signature_validates_against_issuer(subject, c)) {
            return c;
        }
    }
    return NULL;
}

BOOL build_cab_trust_stores(HCERTSTORE hCabStore,
    HCERTSTORE* outRoots,
    HCERTSTORE* outIntermediates,
    DWORD* outRootCount,
    DWORD* outIntermediateCount) {
    if (outRoots) *outRoots = NULL;
    if (outIntermediates) *outIntermediates = NULL;
    if (outRootCount) *outRootCount = 0;
    if (outIntermediateCount) *outIntermediateCount = 0;

    if (!hCabStore) return FALSE;

    HCERTSTORE roots = NULL;
    if (outRoots || outRootCount) {
        roots = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
        if (!roots) return FALSE;
    }

    HCERTSTORE intermediates = NULL;
    if (outIntermediates || outIntermediateCount) {
        intermediates = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
        if (!intermediates) {
            if (roots) CertCloseStore(roots, 0);
            return FALSE;
        }
    }

    DWORD rootCount = 0;
    DWORD intermediateCount = 0;
    PCCERT_CONTEXT c = NULL;

    while ((c = CertEnumCertificatesInStore(hCabStore, c)) != NULL) {
        if (cert_is_self_signed(c)) {
            if (roots) {
                if (CertAddCertificateContextToStore(roots, c, CERT_STORE_ADD_ALWAYS, NULL)) {
                    rootCount++;
                }
            }
        }
        else {
            if (intermediates) {
                if (CertAddCertificateContextToStore(intermediates, c, CERT_STORE_ADD_ALWAYS, NULL)) {
                    intermediateCount++;
                }
            }
        }
    }

    if (outRoots) {
        *outRoots = roots;
    }
    else if (roots) {
        CertCloseStore(roots, 0);
    }

    if (outIntermediates) {
        *outIntermediates = intermediates;
    }
    else if (intermediates) {
        CertCloseStore(intermediates, 0);
    }

    if (outRootCount) *outRootCount = rootCount;
    if (outIntermediateCount) *outIntermediateCount = intermediateCount;
    return TRUE;
}

static BOOL asn1_read_tl(const BYTE* buf, DWORD len, DWORD* pos, BYTE* out_tag, DWORD* out_vlen) {
    if (!buf || !pos || !out_tag || !out_vlen || *pos >= len) return FALSE;
    *out_tag = buf[(*pos)++];
    if (*pos >= len) return FALSE;
    BYTE b = buf[(*pos)++];
    if ((b & 0x80) == 0) {
        *out_vlen = b;
    }
    else {
        BYTE n = b & 0x7F;
        if (n == 0 || n > 4 || *pos + n > len) return FALSE;
        DWORD v = 0;
        for (BYTE i = 0; i < n; i++) {
            v = (v << 8) | buf[(*pos)++];
        }
        *out_vlen = v;
    }
    if (*out_vlen > len - *pos) return FALSE;
    return TRUE;
}

static BOOL decode_rsa_spki_fallback(const BYTE* pub_bytes, DWORD pub_len, BYTE** outBlob, DWORD* outBlobSize) {
    if (!pub_bytes || pub_len < 10 || !outBlob || !outBlobSize) return FALSE;
    *outBlob = NULL;
    *outBlobSize = 0;

    DWORD pos = 0;
    BYTE tag = 0;
    DWORD seq_len = 0;
    if (!asn1_read_tl(pub_bytes, pub_len, &pos, &tag, &seq_len) || tag != 0x30) return FALSE;
    DWORD seq_end = pos + seq_len;

    DWORD mod_len = 0;
    if (!asn1_read_tl(pub_bytes, seq_end, &pos, &tag, &mod_len) || tag != 0x02 || mod_len == 0) return FALSE;
    const BYTE* mod_ptr = pub_bytes + pos;
    pos += mod_len;
    while (mod_len > 1 && mod_ptr[0] == 0x00) {
        mod_ptr++;
        mod_len--;
    }

    DWORD exp_len = 0;
    if (!asn1_read_tl(pub_bytes, seq_end, &pos, &tag, &exp_len) || tag != 0x02 || exp_len == 0) return FALSE;
    const BYTE* exp_ptr = pub_bytes + pos;
    while (exp_len > 1 && exp_ptr[0] == 0x00) {
        exp_ptr++;
        exp_len--;
    }

    if (mod_len > 1024 || exp_len > 64) return FALSE;

    DWORD total_size = (DWORD)sizeof(BCRYPT_RSAKEY_BLOB) + exp_len + mod_len;
    BYTE* blob = (BYTE*)malloc(total_size);
    if (!blob) return FALSE;

    BCRYPT_RSAKEY_BLOB* hdr = (BCRYPT_RSAKEY_BLOB*)blob;
    hdr->Magic = BCRYPT_RSAPUBLIC_MAGIC;
    hdr->BitLength = mod_len * 8;
    hdr->cbPublicExp = exp_len;
    hdr->cbModulus = mod_len;
    hdr->cbPrime1 = 0;
    hdr->cbPrime2 = 0;

    memcpy(blob + sizeof(BCRYPT_RSAKEY_BLOB), exp_ptr, exp_len);
    memcpy(blob + sizeof(BCRYPT_RSAKEY_BLOB) + exp_len, mod_ptr, mod_len);

    *outBlob = blob;
    *outBlobSize = total_size;
    return TRUE;
}

static BOOL is_rsa_spki_oid(const char* oid) {
    if (!oid) return FALSE;
    return (strcmp(oid, szOID_RSA_RSA) == 0 ||
        strcmp(oid, szOID_RSAES_OAEP) == 0 ||
        strcmp(oid, "1.2.840.113549.1.1.10") == 0);
}

BOOL export_cert_public_key_blob(PCCERT_CONTEXT cert, BYTE** outBlob, DWORD* outBlobSize) {
    if (!outBlob || !outBlobSize) return FALSE;
    *outBlob = NULL;
    *outBlobSize = 0;

    if (!cert || !cert->pCertInfo) return FALSE;
    const char* oid = cert->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId;
    if (!oid) return FALSE;

    BOOL is_rsa = is_rsa_spki_oid(oid);
    BOOL is_ecc = (strcmp(oid, szOID_ECC_PUBLIC_KEY) == 0);
    if (!is_rsa && !is_ecc) return FALSE;

    BCRYPT_KEY_HANDLE hKey = NULL;
    DWORD cb = 0;

    if (CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING,
        &cert->pCertInfo->SubjectPublicKeyInfo,
        0,
        NULL,
        &hKey)) {
        LPCWSTR blobType = is_rsa ? BCRYPT_RSAPUBLIC_BLOB : BCRYPT_ECCPUBLIC_BLOB;
        if (BCryptExportKey(hKey, NULL, blobType, NULL, 0, &cb, 0) == STATUS_SUCCESS && cb > 0) {
            *outBlob = (BYTE*)malloc(cb);
            if (*outBlob) {
                if (BCryptExportKey(hKey, NULL, blobType, *outBlob, cb, outBlobSize, 0) == STATUS_SUCCESS) {
                    BCryptDestroyKey(hKey);
                    return TRUE;
                }
                free(*outBlob);
                *outBlob = NULL;
                *outBlobSize = 0;
            }
        }
        BCryptDestroyKey(hKey);
    }

    if (is_rsa) {
        return decode_rsa_spki_fallback(
            cert->pCertInfo->SubjectPublicKeyInfo.PublicKey.pbData,
            cert->pCertInfo->SubjectPublicKeyInfo.PublicKey.cbData,
            outBlob,
            outBlobSize);
    }

    if (is_ecc) {
        const BYTE* pk = cert->pCertInfo->SubjectPublicKeyInfo.PublicKey.pbData;
        DWORD pk_len = cert->pCertInfo->SubjectPublicKeyInfo.PublicKey.cbData;
        if (pk && pk_len >= 65 && pk[0] == 0x04 && ((pk_len - 1) % 2) == 0) {
            DWORD coord_len = (pk_len - 1) / 2;
            DWORD magic = 0;
            if (coord_len == 32) magic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
            else if (coord_len == 48) magic = BCRYPT_ECDH_PUBLIC_P384_MAGIC;
            else if (coord_len == 66) magic = BCRYPT_ECDH_PUBLIC_P521_MAGIC;

            if (magic != 0) {
                DWORD total = (DWORD)sizeof(BCRYPT_ECCKEY_BLOB) + 2 * coord_len;
                BYTE* blob = (BYTE*)malloc(total);
                if (blob) {
                    BCRYPT_ECCKEY_BLOB* hdr = (BCRYPT_ECCKEY_BLOB*)blob;
                    hdr->dwMagic = magic;
                    hdr->cbKey = coord_len;
                    memcpy(blob + sizeof(BCRYPT_ECCKEY_BLOB), pk + 1, 2 * coord_len);
                    *outBlob = blob;
                    *outBlobSize = total;
                    return TRUE;
                }
            }
        }
    }

    return FALSE;
}

static BOOL rsa_blobs_equal(const BYTE* a, DWORD a_len, const BYTE* b, DWORD b_len) {
    if (!a || !b || a_len < sizeof(BCRYPT_RSAKEY_BLOB) || b_len < sizeof(BCRYPT_RSAKEY_BLOB)) return FALSE;
    const BCRYPT_RSAKEY_BLOB* ha = (const BCRYPT_RSAKEY_BLOB*)a;
    const BCRYPT_RSAKEY_BLOB* hb = (const BCRYPT_RSAKEY_BLOB*)b;
    if (ha->Magic != BCRYPT_RSAPUBLIC_MAGIC || hb->Magic != BCRYPT_RSAPUBLIC_MAGIC) return FALSE;
    if (a_len < sizeof(BCRYPT_RSAKEY_BLOB) + ha->cbPublicExp + ha->cbModulus) return FALSE;
    if (b_len < sizeof(BCRYPT_RSAKEY_BLOB) + hb->cbPublicExp + hb->cbModulus) return FALSE;

    const BYTE* ea = a + sizeof(BCRYPT_RSAKEY_BLOB);
    DWORD eal = ha->cbPublicExp;
    while (eal > 1 && ea[0] == 0) { ea++; eal--; }

    const BYTE* eb = b + sizeof(BCRYPT_RSAKEY_BLOB);
    DWORD ebl = hb->cbPublicExp;
    while (ebl > 1 && eb[0] == 0) { eb++; ebl--; }

    if (eal != ebl || memcmp(ea, eb, eal) != 0) return FALSE;

    const BYTE* ma = a + sizeof(BCRYPT_RSAKEY_BLOB) + ha->cbPublicExp;
    DWORD mal = ha->cbModulus;
    while (mal > 1 && ma[0] == 0) { ma++; mal--; }

    const BYTE* mb = b + sizeof(BCRYPT_RSAKEY_BLOB) + hb->cbPublicExp;
    DWORD mbl = hb->cbModulus;
    while (mbl > 1 && mb[0] == 0) { mb++; mbl--; }

    return (mal == mbl && memcmp(ma, mb, mal) == 0);
}

static BOOL is_ecc_magic_for_size(DWORD magic, DWORD cbKey) {
    if (cbKey == 32) return (magic == BCRYPT_ECDH_PUBLIC_P256_MAGIC || magic == BCRYPT_ECDSA_PUBLIC_P256_MAGIC);
    if (cbKey == 48) return (magic == BCRYPT_ECDH_PUBLIC_P384_MAGIC || magic == BCRYPT_ECDSA_PUBLIC_P384_MAGIC);
    if (cbKey == 66) return (magic == BCRYPT_ECDH_PUBLIC_P521_MAGIC || magic == BCRYPT_ECDSA_PUBLIC_P521_MAGIC);
    return FALSE;
}

static BOOL ecc_blobs_equal(const BYTE* a, DWORD a_len, const BYTE* b, DWORD b_len) {
    if (!a || !b || a_len < sizeof(BCRYPT_ECCKEY_BLOB) || b_len < sizeof(BCRYPT_ECCKEY_BLOB)) return FALSE;
    const BCRYPT_ECCKEY_BLOB* ha = (const BCRYPT_ECCKEY_BLOB*)a;
    const BCRYPT_ECCKEY_BLOB* hb = (const BCRYPT_ECCKEY_BLOB*)b;
    if (ha->cbKey != hb->cbKey || ha->cbKey == 0) return FALSE;
    if (!is_ecc_magic_for_size(ha->dwMagic, ha->cbKey) || !is_ecc_magic_for_size(hb->dwMagic, hb->cbKey)) return FALSE;
    if (a_len < sizeof(BCRYPT_ECCKEY_BLOB) + 2 * ha->cbKey) return FALSE;
    if (b_len < sizeof(BCRYPT_ECCKEY_BLOB) + 2 * hb->cbKey) return FALSE;

    return (memcmp(a + sizeof(BCRYPT_ECCKEY_BLOB), b + sizeof(BCRYPT_ECCKEY_BLOB), 2 * ha->cbKey) == 0);
}

BOOL ekpub_matches_cert(PCCERT_CONTEXT cert, const BYTE* ekPub, DWORD ekPubSize) {
    if (!cert || !ekPub || ekPubSize < sizeof(DWORD)) return FALSE;

    BYTE* certBlob = NULL;
    DWORD certBlobSize = 0;
    BOOL ok = FALSE;

    if (export_cert_public_key_blob(cert, &certBlob, &certBlobSize) && certBlob) {
        if (certBlobSize == ekPubSize && memcmp(certBlob, ekPub, ekPubSize) == 0) {
            ok = TRUE;
        }
        else {
            DWORD certMagic = *(const DWORD*)certBlob;
            DWORD ekMagic = *(const DWORD*)ekPub;
            if (certMagic == BCRYPT_RSAPUBLIC_MAGIC && ekMagic == BCRYPT_RSAPUBLIC_MAGIC) {
                ok = rsa_blobs_equal(certBlob, certBlobSize, ekPub, ekPubSize);
            }
            else {
                ok = ecc_blobs_equal(certBlob, certBlobSize, ekPub, ekPubSize);
            }
        }
        free(certBlob);
    }
    return ok;
}

static BOOL calculate_hash_bcrypt(LPCWSTR alg_id, DWORD digest_len, const uint8_t* data, uint32_t size, uint8_t* outDigest) {
    if (!alg_id || !outDigest || (!data && size != 0)) return FALSE;

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    DWORD cbObj = 0, cbData = sizeof(DWORD);
    BOOL success = FALSE;

    if (BCryptOpenAlgorithmProvider(&hAlg, alg_id, NULL, 0) != STATUS_SUCCESS) {
        return FALSE;
    }

    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PBYTE)&cbObj, cbData, &cbData, 0) == STATUS_SUCCESS && cbObj > 0) {
        BYTE* hashObject = (BYTE*)malloc(cbObj);
        if (hashObject) {
            if (BCryptCreateHash(hAlg, &hHash, hashObject, cbObj, NULL, 0, 0) == STATUS_SUCCESS) {
                NTSTATUS status = STATUS_SUCCESS;
                if (data && size > 0) {
                    status = BCryptHashData(hHash, (PUCHAR)data, size, 0);
                }
                if (status == STATUS_SUCCESS &&
                    BCryptFinishHash(hHash, outDigest, digest_len, 0) == STATUS_SUCCESS) {
                    success = TRUE;
                }
                BCryptDestroyHash(hHash);
            }
            free(hashObject);
        }
    }

    BCryptCloseAlgorithmProvider(hAlg, 0);
    return success;
}

BOOL calculate_sha1(const uint8_t* data, uint32_t size, uint8_t outDigest[20]) {
    return calculate_hash_bcrypt(BCRYPT_SHA1_ALGORITHM, 20, data, size, outDigest);
}

BOOL calculate_sha256(const uint8_t* data, uint32_t size, uint8_t outDigest[32]) {
    return calculate_hash_bcrypt(BCRYPT_SHA256_ALGORITHM, 32, data, size, outDigest);
}

BOOL calculate_sha384(const uint8_t* data, uint32_t size, uint8_t outDigest[48]) {
    return calculate_hash_bcrypt(BCRYPT_SHA384_ALGORITHM, 48, data, size, outDigest);
}

BOOL sha256_hex(const BYTE* data, DWORD size, char outHex[65]) {
    if (!outHex) return FALSE;
    BYTE hash[32];
    if (!calculate_sha256((const uint8_t*)data, (uint32_t)size, hash)) {
        outHex[0] = '\0';
        return FALSE;
    }
    for (int i = 0; i < 32; ++i) {
        StringCchPrintfA(outHex + (i * 2), 3, "%02x", hash[i]);
    }
    outHex[64] = '\0';
    return TRUE;
}

BOOL check_issuer_basic_constraints_and_key_usage(PCCERT_CONTEXT cert) {
    if (!cert || !cert->pCertInfo) return FALSE;

    BOOL is_ca = FALSE;
    PCERT_EXTENSION ext2 = CertFindExtension(szOID_BASIC_CONSTRAINTS2,
        cert->pCertInfo->cExtension,
        cert->pCertInfo->rgExtension);
    if (ext2 && ext2->Value.pbData && ext2->Value.cbData > 0) {
        CERT_BASIC_CONSTRAINTS2_INFO bc = { 0 };
        DWORD cb = sizeof(bc);
        if (!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            X509_BASIC_CONSTRAINTS2,
            ext2->Value.pbData,
            ext2->Value.cbData,
            0,
            NULL,
            &bc,
            &cb)) {
            return FALSE;
        }
        is_ca = bc.fCA;
    }
    else {
        PCERT_EXTENSION ext1 = CertFindExtension(szOID_BASIC_CONSTRAINTS,
            cert->pCertInfo->cExtension,
            cert->pCertInfo->rgExtension);
        if (!ext1 || !ext1->Value.pbData || ext1->Value.cbData == 0) {
            return FALSE;
        }
        PCERT_BASIC_CONSTRAINTS_INFO bc1 = NULL;
        DWORD cb = 0;
        if (!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            X509_BASIC_CONSTRAINTS,
            ext1->Value.pbData,
            ext1->Value.cbData,
            CRYPT_DECODE_ALLOC_FLAG,
            NULL,
            &bc1,
            &cb) || !bc1) {
            return FALSE;
        }
        if (bc1->SubjectType.cbData > 0 && bc1->SubjectType.pbData) {
            is_ca = ((bc1->SubjectType.pbData[0] & CERT_CA_SUBJECT_FLAG) != 0);
        }
        LocalFree(bc1);
    }

    if (!is_ca) return FALSE;

    PCERT_EXTENSION kuExt = CertFindExtension(szOID_KEY_USAGE,
        cert->pCertInfo->cExtension,
        cert->pCertInfo->rgExtension);
    if (kuExt && kuExt->Value.pbData && kuExt->Value.cbData > 0) {
        BYTE keyUsage[2] = { 0 };
        if (!CertGetIntendedKeyUsage(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            cert->pCertInfo,
            keyUsage,
            sizeof(keyUsage))) {
            return FALSE;
        }
        if ((keyUsage[0] & CERT_KEY_CERT_SIGN_KEY_USAGE) == 0) {
            return FALSE;
        }
    }

    return TRUE;
}

BOOL check_cert_revocation(PCCERT_CONTEXT cert) {
    if (!cert) return FALSE;

    CERT_REVOCATION_STATUS rev = { sizeof(rev) };
    PVOID rgpvContext[1] = { (PVOID)cert };

    if (CertVerifyRevocation(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        CERT_CONTEXT_REVOCATION_TYPE,
        1,
        rgpvContext,
        0,
        NULL,
        &rev)) {
        return TRUE;
    }

    if (rev.dwError == CRYPT_E_REVOKED) {
        return FALSE;
    }

    return TRUE;
}