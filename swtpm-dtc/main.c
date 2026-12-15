#include "tpm.h"

static BOOL is_cert_store_empty(HCERTSTORE hStore) {
    if (!hStore) return TRUE;
    PCCERT_CONTEXT first = CertEnumCertificatesInStore(hStore, NULL);
    if (!first) return TRUE;
    CertFreeCertificateContext(first);
    return FALSE;
}

static void add_downloaded_cert_or_bundle_to_store(HCERTSTORE hStore, const BYTE* data, DWORD size) {
    if (!hStore || !data || size == 0) return;
    add_all_certs_from_buffer(hStore, data, size);
}

static void merge_cert_store(HCERTSTORE hDst, HCERTSTORE hSrc) {
    if (!hDst || !hSrc) return;
    PCCERT_CONTEXT c = NULL;
    while ((c = CertEnumCertificatesInStore(hSrc, c)) != NULL) {
        CertAddCertificateContextToStore(hDst, c, CERT_STORE_ADD_USE_EXISTING, NULL);
    }
}

static void import_registry_ek_certs_to_store(HCERTSTORE hDst) {
    if (!hDst) return;
    HKEY hKey = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI\\Endorsement", 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return;
    }
    const wchar_t* vals[] = { L"EKCertStore", L"EkCert", L"EndorsementCert" };
    for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
        DWORD dwType = 0, cbData = 0;
        if (RegQueryValueExW(hKey, vals[i], NULL, &dwType, NULL, &cbData) == ERROR_SUCCESS &&
            dwType == REG_BINARY && cbData > 0 && cbData <= 131072) {
            BYTE* buf = (BYTE*)malloc(cbData);
            if (buf) {
                if (RegQueryValueExW(hKey, vals[i], NULL, &dwType, buf, &cbData) == ERROR_SUCCESS) {
                    add_all_certs_from_buffer(hDst, buf, cbData);
                }
                free(buf);
            }
        }
    }
    RegCloseKey(hKey);
}

static BOOL extract_key_id_from_aki(PCCERT_CONTEXT cert, CRYPT_DATA_BLOB* out_kid) {
    if (!cert || !cert->pCertInfo || !out_kid) return FALSE;
    out_kid->pbData = NULL;
    out_kid->cbData = 0;

    PCERT_EXTENSION pExt2 = CertFindExtension(szOID_AUTHORITY_KEY_IDENTIFIER2,
        cert->pCertInfo->cExtension, cert->pCertInfo->rgExtension);
    if (pExt2 && pExt2->Value.pbData && pExt2->Value.cbData > 0) {
        PCERT_AUTHORITY_KEY_ID2_INFO pAki = NULL;
        DWORD cbAki = 0;
        if (CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, szOID_AUTHORITY_KEY_IDENTIFIER2,
            pExt2->Value.pbData, pExt2->Value.cbData, CRYPT_DECODE_ALLOC_FLAG, NULL, &pAki, &cbAki) && pAki) {
            if (pAki->KeyId.cbData > 0 && pAki->KeyId.pbData) {
                out_kid->pbData = (BYTE*)malloc(pAki->KeyId.cbData);
                if (out_kid->pbData) {
                    memcpy(out_kid->pbData, pAki->KeyId.pbData, pAki->KeyId.cbData);
                    out_kid->cbData = pAki->KeyId.cbData;
                }
            }
            LocalFree(pAki);
            if (out_kid->cbData > 0) return TRUE;
        }
    }

    PCERT_EXTENSION pExt1 = CertFindExtension(szOID_AUTHORITY_KEY_IDENTIFIER,
        cert->pCertInfo->cExtension, cert->pCertInfo->rgExtension);
    if (pExt1 && pExt1->Value.pbData && pExt1->Value.cbData > 0) {
        PCERT_AUTHORITY_KEY_ID_INFO pAki1 = NULL;
        DWORD cbAki1 = 0;
        if (CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, szOID_AUTHORITY_KEY_IDENTIFIER,
            pExt1->Value.pbData, pExt1->Value.cbData, CRYPT_DECODE_ALLOC_FLAG, NULL, &pAki1, &cbAki1) && pAki1) {
            if (pAki1->KeyId.cbData > 0 && pAki1->KeyId.pbData) {
                out_kid->pbData = (BYTE*)malloc(pAki1->KeyId.cbData);
                if (out_kid->pbData) {
                    memcpy(out_kid->pbData, pAki1->KeyId.pbData, pAki1->KeyId.cbData);
                    out_kid->cbData = pAki1->KeyId.cbData;
                }
            }
            LocalFree(pAki1);
            if (out_kid->cbData > 0) return TRUE;
        }
    }

    return FALSE;
}

static BOOL extract_ski(PCCERT_CONTEXT cert, CRYPT_DATA_BLOB* out_ski) {
    if (!cert || !cert->pCertInfo || !out_ski) return FALSE;
    out_ski->pbData = NULL;
    out_ski->cbData = 0;

    PCERT_EXTENSION pExt = CertFindExtension(szOID_SUBJECT_KEY_IDENTIFIER,
        cert->pCertInfo->cExtension, cert->pCertInfo->rgExtension);
    if (!pExt || !pExt->Value.pbData || pExt->Value.cbData == 0) return FALSE;

    PCRYPT_DATA_BLOB pSki = NULL;
    DWORD cbSki = 0;
    if (CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, szOID_SUBJECT_KEY_IDENTIFIER,
        pExt->Value.pbData, pExt->Value.cbData, CRYPT_DECODE_ALLOC_FLAG, NULL, &pSki, &cbSki) && pSki) {
        if (pSki->cbData > 0 && pSki->pbData) {
            out_ski->pbData = (BYTE*)malloc(pSki->cbData);
            if (out_ski->pbData) {
                memcpy(out_ski->pbData, pSki->pbData, pSki->cbData);
                out_ski->cbData = pSki->cbData;
            }
        }
        LocalFree(pSki);
        return (out_ski->cbData > 0);
    }
    return FALSE;
}

static PCCERT_CONTEXT find_cryptographic_issuer_in_store(HCERTSTORE hStore, PCCERT_CONTEXT leaf) {
    if (!hStore || !leaf || !leaf->pCertInfo) return NULL;

    CRYPT_DATA_BLOB aki = { 0 };
    if (extract_key_id_from_aki(leaf, &aki)) {
        PCCERT_CONTEXT candidate = NULL;
        while ((candidate = CertEnumCertificatesInStore(hStore, candidate)) != NULL) {
            CRYPT_DATA_BLOB ski = { 0 };
            if (extract_ski(candidate, &ski)) {
                BOOL match = (aki.cbData == ski.cbData && memcmp(aki.pbData, ski.pbData, aki.cbData) == 0);
                free(ski.pbData);
                if (match && cert_signature_validates_against_issuer(leaf, candidate)) {
                    free(aki.pbData);
                    return candidate;
                }
            }
        }
        free(aki.pbData);
    }

    PCCERT_CONTEXT candidate = NULL;
    while ((candidate = CertFindCertificateInStore(
        hStore,
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        0,
        CERT_FIND_SUBJECT_NAME,
        &leaf->pCertInfo->Issuer,
        candidate)) != NULL)
    {
        if (cert_signature_validates_against_issuer(leaf, candidate)) {
            return candidate;
        }
    }

    candidate = NULL;
    while ((candidate = CertEnumCertificatesInStore(hStore, candidate)) != NULL) {
        if (!cert_equals(candidate, leaf)) {
            if (cert_signature_validates_against_issuer(leaf, candidate)) {
                return candidate;
            }
        }
    }

    return NULL;
}

static BOOL cert_is_pinned_vendor_root(PCCERT_CONTEXT cert, char* out_label, size_t out_cap) {
    if (!cert || !cert->pbCertEncoded || cert->cbCertEncoded == 0) return FALSE;
    char sha256_str[65] = { 0 };
    if (!sha256_hex(cert->pbCertEncoded, cert->cbCertEncoded, sha256_str)) return FALSE;

    static const struct {
        const char* sha256;
        const char* name;
    } pinned_roots[] = {
        { "67bd247292691e565e2d53194bc0d614011d85a6249a3a5e63720d97cf411eb5", "AMDTPM Root CA (2014-2039)" },
        { "beb40bb7fc7a1e8f92e641f6792154998f80e4fc711fb0aa9528b799c09d9d5b", "Intel OnDie CA Root" },
        { "b86371235884fb823f926d0ec3a474fbbf8b40f194b4d23c1a2a24683a2db854", "Nuvoton TPM Root CA 2110" },
        { "38689143cf8e635a07145cb4cb05da7e08f43f6903f91479647a57a3c74a441f", "Nuvoton TPM Root CA 2111" },
        { "d2f18a9aa8a4d22e954f85b4628d0dc63007f53c48554bf2bcba24565cccf4c8", "Infineon OPTIGA TPM Root CA" },
        { "f3a5b0c0916d5f11e5d3bc672e042ccdb4c754d58cd7f5d20f9e95a3cb39bb05", "Infineon OPTIGA ECC Root CA 2" }
    };

    for (size_t i = 0; i < sizeof(pinned_roots) / sizeof(pinned_roots[0]); i++) {
        if (_stricmp(sha256_str, pinned_roots[i].sha256) == 0) {
            if (out_label && out_cap > 0) StringCchCopyA(out_label, out_cap, pinned_roots[i].name);
            return TRUE;
        }
    }
    return FALSE;
}

static BOOL root_equivalent_to_cab_trust(PCCERT_CONTEXT candidateRoot, HCERTSTORE hCabRoots, HCERTSTORE hCabStore) {
    if (!candidateRoot || !candidateRoot->pCertInfo) return FALSE;

    if (hCabRoots) {
        PCCERT_CONTEXT cabRoot = NULL;
        while ((cabRoot = CertEnumCertificatesInStore(hCabRoots, cabRoot)) != NULL) {
            if (cabRoot->pCertInfo &&
                CertComparePublicKeyInfo(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    &candidateRoot->pCertInfo->SubjectPublicKeyInfo,
                    &cabRoot->pCertInfo->SubjectPublicKeyInfo) &&
                CertCompareCertificateName(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    &candidateRoot->pCertInfo->Subject,
                    &cabRoot->pCertInfo->Subject)) {
                CertFreeCertificateContext(cabRoot);
                return TRUE;
            }
        }
    }

    if (hCabStore) {
        PCCERT_CONTEXT cabCert = NULL;
        while ((cabCert = CertEnumCertificatesInStore(hCabStore, cabCert)) != NULL) {
            if (!cert_is_self_signed(cabCert) &&
                cabCert->pCertInfo &&
                CertCompareCertificateName(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    &cabCert->pCertInfo->Issuer,
                    &candidateRoot->pCertInfo->Subject) &&
                cert_signature_validates_against_issuer(cabCert, candidateRoot)) {
                CertFreeCertificateContext(cabCert);
                return TRUE;
            }
        }
    }

    return FALSE;
}

static BOOL hosts_file_overrides_domain(const char* domain) {
    char sys_dir[MAX_PATH] = { 0 };
    if (GetSystemDirectoryA(sys_dir, sizeof(sys_dir)) == 0) return TRUE;
    char hosts_path[MAX_PATH] = { 0 };
    StringCchPrintfA(hosts_path, sizeof(hosts_path), "%s\\drivers\\etc\\hosts", sys_dir);

    FILE* fp = NULL;
    if (fopen_s(&fp, hosts_path, "r") != 0 || !fp) return FALSE;

    char line[1024];
    BOOL found = FALSE;
    while (fgets(line, sizeof(line), fp)) {
        char* hash = strchr(line, '#');
        if (hash) *hash = '\0';
        size_t dl = strlen(domain);
        size_t ll = strlen(line);
        if (ll >= dl) {
            for (size_t i = 0; i <= ll - dl; i++) {
                if (_strnicmp(line + i, domain, dl) == 0) {
                    found = TRUE;
                    break;
                }
            }
        }
        if (found) break;
    }
    fclose(fp);
    return found;
}

static BOOL is_trusted_amd_aia_url(const WCHAR* raw_url, WCHAR* out_path, size_t out_cap, BOOL* out_prefers_https) {
    if (!raw_url || !out_path || out_cap == 0) return FALSE;
    out_path[0] = L'\0';
    if (out_prefers_https) *out_prefers_https = TRUE;

    const WCHAR* p = NULL;
    if (_wcsnicmp(raw_url, L"https://ftpm.amd.com/pki/aia/", 29) == 0) {
        p = raw_url + 20;
        if (out_prefers_https) *out_prefers_https = TRUE;
    }
    else if (_wcsnicmp(raw_url, L"http://ftpm.amd.com/pki/aia/", 28) == 0) {
        p = raw_url + 19;
        if (out_prefers_https) *out_prefers_https = FALSE;
    }
    else {
        return FALSE;
    }

    if (wcsstr(p, L"..") || wcschr(p, L'@') || wcschr(p, L'?') || wcschr(p, L'#') || wcschr(p, L' ')) {
        return FALSE;
    }
    if (wcslen(p) <= 9 || wcslen(p) >= out_cap) return FALSE;
    StringCchCopyW(out_path, out_cap, p);
    return TRUE;
}

static BOOL winhttp_download_amd_pki(const WCHAR* path, BOOL use_https, BYTE** out_data, DWORD* out_size) {
    if (!path || !out_data || !out_size) return FALSE;
    *out_data = NULL;
    *out_size = 0;

    HINTERNET hSession = WinHttpOpen(L"swtpm-dtc/5.3", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return FALSE;

    DWORD timeout_ms = 5000;
    WinHttpSetTimeouts(hSession, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

    INTERNET_PORT port = use_https ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT;
    DWORD flags = use_https ? WINHTTP_FLAG_SECURE : 0;

    HINTERNET hConnect = WinHttpConnect(hSession, L"ftpm.amd.com", port, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        return FALSE;
    }

    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", path, NULL, WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return FALSE;
    }

    BOOL ok = FALSE;
    if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hRequest, NULL)) {

        DWORD status_code = 0, cb_status = sizeof(status_code);
        if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &cb_status, WINHTTP_NO_HEADER_INDEX) &&
            status_code == 200) {

            DWORD cap = 8192;
            BYTE* buf = (BYTE*)malloc(cap);
            DWORD total = 0;
            if (buf) {
                DWORD avail = 0;
                ok = TRUE;
                while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
                    if (total + avail > 262144) { ok = FALSE; break; }
                    if (total + avail > cap) {
                        DWORD new_cap = cap * 2;
                        while (new_cap < total + avail) new_cap *= 2;
                        BYTE* tmp = (BYTE*)realloc(buf, new_cap);
                        if (!tmp) { ok = FALSE; break; }
                        buf = tmp;
                        cap = new_cap;
                    }
                    DWORD read = 0;
                    if (!WinHttpReadData(hRequest, buf + total, avail, &read)) { ok = FALSE; break; }
                    total += read;
                }
                if (ok && total > 0) {
                    *out_data = buf;
                    *out_size = total;
                }
                else {
                    free(buf);
                    ok = FALSE;
                }
            }
        }
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return ok;
}

static BOOL fetch_amd_pki_path(const WCHAR* path, BOOL prefers_https, BYTE** out_data, DWORD* out_size) {
    if (prefers_https) {
        if (winhttp_download_amd_pki(path, TRUE, out_data, out_size)) return TRUE;
        return winhttp_download_amd_pki(path, FALSE, out_data, out_size);
    }
    if (winhttp_download_amd_pki(path, TRUE, out_data, out_size)) return TRUE;
    return winhttp_download_amd_pki(path, FALSE, out_data, out_size);
}

static BOOL verify_amd_root_via_live_pki(
    PCCERT_CONTEXT rootCert,
    PCCERT_CONTEXT childCert,
    const BYTE* ekPub,
    DWORD ekPubSize)
{
    if (!rootCert || !rootCert->pCertInfo) return FALSE;

    char subj[256] = { 0 };
    CertGetNameStringA(rootCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, subj, sizeof(subj));
    if (strstr(subj, "AMD") == NULL && strstr(subj, "amd") == NULL) {
        return FALSE;
    }

    if (hosts_file_overrides_domain("ftpm.amd.com")) {
        printf("    [!] Hosts file overrides ftpm.amd.com; refusing AMD PKI lookup.\n");
        return FALSE;
    }

    HCERTSTORE hAmdLive = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (!hAmdLive) return FALSE;

    /* 1. Fetch via child/root AIA URLs (supports both HTTPS and HTTP on ftpm.amd.com/pki/aia/) */
    const PCCERT_CONTEXT sources[2] = { childCert, rootCert };
    for (int s = 0; s < 2; s++) {
        if (!sources[s]) continue;
        WSTRINGLIST urls = { 0 };
        if (extract_aia_ca_issuers(sources[s], &urls)) {
            for (size_t i = 0; i < urls.count; i++) {
                WCHAR aia_path[512];
                BOOL pref_https = TRUE;
                if (is_trusted_amd_aia_url(urls.items[i], aia_path, _countof(aia_path), &pref_https)) {
                    BYTE* data = NULL;
                    DWORD sz = 0;
                    if ((fetch_amd_pki_path(aia_path, pref_https, &data, &sz) ||
                        download_url_to_memory(urls.items[i], &data, &sz)) && data && sz > 0) {
                        add_all_certs_from_buffer(hAmdLive, data, sz);
                    }
                    if (data) free(data);
                }
            }
            free_wstringlist(&urls);
        }
    }

    /* 2. Cross-verify AMD RSA EK deterministic lookup ID against ftpm.amd.com/pki/aia/ */
    if (ekPub && ekPubSize > 0) {
        char hex64[65] = { 0 }, hex32[33] = { 0 };
        if (tpm_compute_amd_ek_lookup_hashes(ekPub, ekPubSize, hex64, hex32)) {
            WCHAR ek_path[128];
            const char* ids[2] = { hex32, hex64 };
            for (int k = 0; k < 2; k++) {
                if (!ids[k][0]) continue;
                WCHAR wid[80] = { 0 };
                MultiByteToWideChar(CP_UTF8, 0, ids[k], -1, wid, _countof(wid));
                StringCchPrintfW(ek_path, _countof(ek_path), L"/pki/aia/%s", wid);
                BYTE* data = NULL;
                DWORD sz = 0;
                if (fetch_amd_pki_path(ek_path, FALSE, &data, &sz) && data && sz > 0) {
                    HCERTSTORE hEkFetched = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
                    if (hEkFetched) {
                        add_all_certs_from_buffer(hEkFetched, data, sz);
                        PCCERT_CONTEXT f = NULL;
                        while ((f = CertEnumCertificatesInStore(hEkFetched, f)) != NULL) {
                            WSTRINGLIST sub_urls = { 0 };
                            if (extract_aia_ca_issuers(f, &sub_urls)) {
                                for (size_t u = 0; u < sub_urls.count; u++) {
                                    WCHAR sub_path[512];
                                    BOOL pref_https = FALSE;
                                    if (is_trusted_amd_aia_url(sub_urls.items[u], sub_path, _countof(sub_path), &pref_https)) {
                                        BYTE* d2 = NULL;
                                        DWORD sz2 = 0;
                                        if ((fetch_amd_pki_path(sub_path, pref_https, &d2, &sz2) ||
                                            download_url_to_memory(sub_urls.items[u], &d2, &sz2)) && d2 && sz2 > 0) {
                                            add_all_certs_from_buffer(hAmdLive, d2, sz2);
                                        }
                                        if (d2) free(d2);
                                    }
                                }
                                free_wstringlist(&sub_urls);
                            }
                        }
                        CertCloseStore(hEkFetched, 0);
                    }
                    free(data);
                }
            }
        }
    }

    /* 3. Walk any downloaded intermediates from ftpm.amd.com up to their AMDTPM root */
    for (int hop = 0; hop < 3; hop++) {
        PCCERT_CONTEXT c = NULL;
        while ((c = CertEnumCertificatesInStore(hAmdLive, c)) != NULL) {
            WSTRINGLIST urls2 = { 0 };
            if (extract_aia_ca_issuers(c, &urls2)) {
                for (size_t i = 0; i < urls2.count; i++) {
                    WCHAR p2[512];
                    BOOL pref_https = FALSE;
                    if (is_trusted_amd_aia_url(urls2.items[i], p2, _countof(p2), &pref_https)) {
                        BYTE* d = NULL;
                        DWORD sz = 0;
                        if ((fetch_amd_pki_path(p2, pref_https, &d, &sz) ||
                            download_url_to_memory(urls2.items[i], &d, &sz)) && d && sz > 0) {
                            add_all_certs_from_buffer(hAmdLive, d, sz);
                        }
                        if (d) free(d);
                    }
                }
                free_wstringlist(&urls2);
            }
        }
    }

    BOOL verified = FALSE;
    if (store_contains_cert_exact(hAmdLive, rootCert)) {
        verified = TRUE;
    }
    else if (childCert) {
        PCCERT_CONTEXT liveIssuer = find_cryptographic_issuer_in_store(hAmdLive, childCert);
        if (liveIssuer) {
            if (cert_equals(liveIssuer, rootCert) ||
                (liveIssuer->pCertInfo &&
                    CertComparePublicKeyInfo(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                        &liveIssuer->pCertInfo->SubjectPublicKeyInfo,
                        &rootCert->pCertInfo->SubjectPublicKeyInfo))) {
                verified = TRUE;
            }
            CertFreeCertificateContext(liveIssuer);
        }
    }

    CertCloseStore(hAmdLive, 0);
    return verified;
}

static BOOL manual_ek_chain_walk(
    PCCERT_CONTEXT leaf,
    PCCERT_CONTEXT childCert,
    HCERTSTORE hCabRoots,
    HCERTSTORE hCabStore,
    HCERTSTORE hCandidateStore,
    const BYTE* ekPub,
    DWORD ekPubSize,
    DWORD depth,
    PCCERT_CONTEXT* outLeaf,
    FILE* out)
{
    char subject[1024] = { 0 };
    char issuerName[1024] = { 0 };

    if (!out) out = stdout;
    if (!leaf || !leaf->pCertInfo || !hCabRoots || !hCandidateStore || depth > 8) return FALSE;

    CertGetNameStringA(leaf, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, subject, _countof(subject));
    CertGetNameStringA(leaf, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, NULL, issuerName, _countof(issuerName));
    fprintf(out, "%*sCertificate:\n", (int)(depth * 2), "");
    fprintf(out, "%*sSubject: %s\n", (int)(depth * 2), "", subject[0] ? subject : "(unknown)");
    fprintf(out, "%*sIssuer : %s\n", (int)(depth * 2), "", issuerName[0] ? issuerName : "(unknown)");

    LONG time_status = CertVerifyTimeValidity(NULL, leaf->pCertInfo);

    if (depth == 0) {
        if (time_status < 0) {
            fprintf(out, "%*s[!] Leaf EK certificate is not yet valid.\n", (int)(depth * 2), "");
            return FALSE;
        }
        if (time_status > 0) {
            fprintf(out, "%*s[!] Leaf EK certificate has expired. Accepting hardware provenance via live POP.\n", (int)(depth * 2), "");
        }
    }
    else {
        if (time_status < 0) {
            fprintf(out, "%*s[!] Intermediate/Root CA certificate is not yet valid.\n", (int)(depth * 2), "");
            return FALSE;
        }
        if (time_status > 0) {
            fprintf(out, "%*s[!] Intermediate/Root CA certificate has expired. Accepting chain pending root trust verification.\n", (int)(depth * 2), "");
        }
    }

    if (depth == 0 && cert_is_self_signed(leaf)) {
        fprintf(out, "%*s[!] Leaf EK certificate is self-signed. Rejecting chain.\n", (int)(depth * 2), "");
        return FALSE;
    }

    if (depth > 0 && store_contains_cert_exact(hCabRoots, leaf)) {
        return TRUE;
    }

    if (cert_is_self_signed(leaf)) {
        if (depth > 0 && root_equivalent_to_cab_trust(leaf, hCabRoots, hCabStore)) {
            fprintf(out, "%*s[+] Self-signed root verified via TrustedTpm.cab cryptographic equivalence.\n", (int)(depth * 2), "");
            return TRUE;
        }

        char pinned_name[128] = { 0 };
        if (depth > 0 && cert_is_pinned_vendor_root(leaf, pinned_name, sizeof(pinned_name))) {
            fprintf(out, "%*s[+] Self-signed root matched pinned vendor anchor: %s.\n", (int)(depth * 2), "", pinned_name);
            return TRUE;
        }

        if (depth > 0 && verify_amd_root_via_live_pki(leaf, childCert, ekPub, ekPubSize)) {
            fprintf(out, "%*s[+] Self-signed AMDTPM root verified against ftpm.amd.com.\n", (int)(depth * 2), "");
            return TRUE;
        }

        fprintf(out, "%*s[!] Self-signed root is NOT in the Microsoft trusted set or verified vendor PKI. Rejecting chain.\n", (int)(depth * 2), "");
        return FALSE;
    }

    if (depth > 0) {
        if (!check_issuer_basic_constraints_and_key_usage(leaf)) {
            fprintf(out, "%*s[!] Basic Constraints validation failed (not a valid CA).\n", (int)(depth * 2), "");
            return FALSE;
        }
    }

    if (!check_cert_revocation(leaf)) {
        fprintf(out, "%*s[!] Certificate revocation verification failed (REVOKED).\n", (int)(depth * 2), "");
        return FALSE;
    }

    PCCERT_CONTEXT issuer = find_cryptographic_issuer_in_store(hCandidateStore, leaf);

    if (!issuer) {
        WSTRINGLIST urls = { 0 };
        if (extract_aia_ca_issuers(leaf, &urls)) {
            for (size_t i = 0; i < urls.count; ++i) {
                if (!urls.items[i]) continue;

                BYTE* data = NULL;
                DWORD size = 0;
                WCHAR amd_path[512];
                BOOL pref_https = FALSE;
                if (is_trusted_amd_aia_url(urls.items[i], amd_path, _countof(amd_path), &pref_https)) {
                    if (!hosts_file_overrides_domain("ftpm.amd.com") &&
                        (fetch_amd_pki_path(amd_path, pref_https, &data, &size) ||
                            download_url_to_memory(urls.items[i], &data, &size)) &&
                        data && size > 0) {
                        add_downloaded_cert_or_bundle_to_store(hCandidateStore, data, size);
                    }
                }
                else if (download_url_to_memory(urls.items[i], &data, &size) && data && size > 0) {
                    add_downloaded_cert_or_bundle_to_store(hCandidateStore, data, size);
                }
                if (data) {
                    free(data);
                    data = NULL;
                }
            }
            free_wstringlist(&urls);
        }

        issuer = find_cryptographic_issuer_in_store(hCandidateStore, leaf);
    }

    if (!issuer) {
        fprintf(out, "%*s[!] No valid issuer certificate found in CAB or through AIA.\n", (int)(depth * 2), "");
        return FALSE;
    }

    if (!manual_ek_chain_walk(issuer, leaf, hCabRoots, hCabStore, hCandidateStore, ekPub, ekPubSize, depth + 1, outLeaf, out)) {
        CertFreeCertificateContext(issuer);
        return FALSE;
    }

    if (depth == 0 && outLeaf && !*outLeaf) {
        *outLeaf = CertDuplicateCertificateContext(leaf);
    }

    CertFreeCertificateContext(issuer);
    return TRUE;
}

static BOOL is_admin(void) {
    BOOL elevated = FALSE;
    HANDLE hToken = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION elevation = { 0 };
        DWORD dwSize = sizeof(elevation);
        if (GetTokenInformation(hToken, TokenElevation, &elevation, sizeof(elevation), &dwSize)) {
            elevated = (elevation.TokenIsElevated != 0);
        }
        CloseHandle(hToken);
    }
    return elevated;
}

static BOOL ek_cert_has_acceptable_usage(PCCERT_CONTEXT cert) {
    if (!cert || !cert->pCertInfo) return FALSE;

    PCERT_EXTENSION bcExt = CertFindExtension(szOID_BASIC_CONSTRAINTS2,
        cert->pCertInfo->cExtension, cert->pCertInfo->rgExtension);
    if (bcExt && bcExt->Value.pbData && bcExt->Value.cbData > 0) {
        CERT_BASIC_CONSTRAINTS2_INFO bc = { 0 };
        DWORD cb = sizeof(bc);
        if (CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, X509_BASIC_CONSTRAINTS2,
            bcExt->Value.pbData, bcExt->Value.cbData, 0, NULL, &bc, &cb) && bc.fCA) {
            return FALSE;
        }
    }

    PCERT_EXTENSION pExt = CertFindExtension(szOID_ENHANCED_KEY_USAGE,
        cert->pCertInfo->cExtension, cert->pCertInfo->rgExtension);
    if (!pExt || !pExt->Value.pbData || pExt->Value.cbData == 0) {
        BYTE ku[2] = { 0 };
        if (CertGetIntendedKeyUsage(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, cert->pCertInfo, ku, sizeof(ku))) {
            if ((ku[0] & (CERT_KEY_CERT_SIGN_KEY_USAGE | CERT_CRL_SIGN_KEY_USAGE)) != 0) {
                return FALSE;
            }
        }
        printf("[!] EK certificate omits EKU extension (legacy profile); validating leaf via KeyUsage + chain.\n");
        return TRUE;
    }

    PCERT_ENHKEY_USAGE pUsage = NULL;
    DWORD cbUsage = 0;
    if (CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, szOID_ENHANCED_KEY_USAGE,
        pExt->Value.pbData, pExt->Value.cbData, CRYPT_DECODE_ALLOC_FLAG, NULL, &pUsage, &cbUsage)) {

        if (!pUsage) return FALSE;

        BOOL found = FALSE;
        if (pUsage->rgpszUsageIdentifier) {
            for (DWORD i = 0; i < pUsage->cUsageIdentifier; i++) {
                if (pUsage->rgpszUsageIdentifier[i] &&
                    strcmp(pUsage->rgpszUsageIdentifier[i], "2.23.133.8.1") == 0) {
                    found = TRUE;
                    break;
                }
            }
        }
        LocalFree(pUsage);
        return found;
    }
    return FALSE;
}

static BOOL verify_ek_by_manual_chain(PCCERT_CONTEXT ekCert,
    const BYTE* ekPub,
    DWORD ekPubSize,
    HCERTSTORE hCabRoots,
    HCERTSTORE hCabStore,
    HCERTSTORE hCandidateStore,
    PCCERT_CONTEXT* outLeaf)
{
    if (outLeaf) *outLeaf = NULL;

    if (!ekCert || !ekPub || !ekPubSize || !hCabRoots || !hCandidateStore) return FALSE;

    if (!ekpub_matches_cert(ekCert, ekPub, ekPubSize)) {
        return FALSE;
    }

    if (!ek_cert_has_acceptable_usage(ekCert)) {
        printf("[!] Validation failed: Certificate lacks valid Endorsement Key usage (2.23.133.8.1).\n");
        return FALSE;
    }

    return manual_ek_chain_walk(ekCert, NULL, hCabRoots, hCabStore, hCandidateStore, ekPub, ekPubSize, 0, outLeaf, stdout);
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static void decode_tcg_id_hex(const char* raw, char out_id[8]) {
    out_id[0] = '\0';
    if (!raw) return;
    if (_strnicmp(raw, "id:", 3) == 0 && strlen(raw) >= 11) {
        const char* h = raw + 3;
        int idx = 0;
        for (int i = 0; i < 4; i++) {
            int hi = hex_nibble(h[i * 2]);
            int lo = hex_nibble(h[i * 2 + 1]);
            if (hi < 0 || lo < 0) return;
            char ch = (char)((hi << 4) | lo);
            if (ch >= 0x20 && ch <= 0x7E) out_id[idx++] = ch;
        }
        out_id[idx] = '\0';
    }
}

static void extract_ek_san_tpm_info(PCCERT_CONTEXT cert, char out_mfg[8], char out_model[64]) {
    out_mfg[0] = '\0';
    out_model[0] = '\0';
    if (!cert || !cert->pCertInfo) return;

    PCERT_EXTENSION ext = CertFindExtension(szOID_SUBJECT_ALT_NAME2,
        cert->pCertInfo->cExtension, cert->pCertInfo->rgExtension);
    if (!ext || !ext->Value.pbData || ext->Value.cbData == 0) return;

    PCERT_ALT_NAME_INFO pSan = NULL;
    DWORD cbSan = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, X509_ALTERNATE_NAME,
        ext->Value.pbData, ext->Value.cbData, CRYPT_DECODE_ALLOC_FLAG, NULL, &pSan, &cbSan) || !pSan) {
        return;
    }

    for (DWORD i = 0; i < pSan->cAltEntry; i++) {
        if (pSan->rgAltEntry[i].dwAltNameChoice == CERT_ALT_NAME_DIRECTORY_NAME) {
            PCERT_NAME_INFO pName = NULL;
            DWORD cbName = 0;
            if (CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, X509_NAME,
                pSan->rgAltEntry[i].DirectoryName.pbData,
                pSan->rgAltEntry[i].DirectoryName.cbData,
                CRYPT_DECODE_ALLOC_FLAG, NULL, &pName, &cbName) && pName) {

                for (DWORD r = 0; r < pName->cRDN; r++) {
                    for (DWORD a = 0; a < pName->rgRDN[r].cRDNAttr; a++) {
                        PCERT_RDN_ATTR attr = &pName->rgRDN[r].rgRDNAttr[a];
                        if (!attr->pszObjId) continue;

                        char val[128] = { 0 };
                        CertRDNValueToStrA(attr->dwValueType, &attr->Value, val, sizeof(val));
                        if (strcmp(attr->pszObjId, "2.23.133.2.1") == 0) {
                            decode_tcg_id_hex(val, out_mfg);
                        }
                        else if (strcmp(attr->pszObjId, "2.23.133.2.2") == 0) {
                            StringCchCopyA(out_model, 64, val);
                        }
                    }
                }
                LocalFree(pName);
            }
        }
    }
    LocalFree(pSan);
}

static BOOL is_discrete_mfg_code(const char* m) {
    if (!m || !m[0]) return FALSE;
    static const char* const discrete[] = {
        "NTC", "IFX", "STM", "ATML", "NSZ", "WEC", "BRCM", "SNS", "TXN", "SMO"
    };
    for (size_t i = 0; i < sizeof(discrete) / sizeof(discrete[0]); i++) {
        if (_strnicmp(m, discrete[i], strlen(discrete[i])) == 0) return TRUE;
    }
    return FALSE;
}

static BOOL is_emulator_mfg_code(const char* m) {
    if (!m || !m[0]) return FALSE;
    static const char* const emulators[] = { "IBM", "VMWA", "SW", "QEMU" };
    for (size_t i = 0; i < sizeof(emulators) / sizeof(emulators[0]); i++) {
        if (_strnicmp(m, emulators[i], strlen(emulators[i])) == 0) return TRUE;
    }
    return FALSE;
}

static BOOL is_integrated_mfg_code(const char* m) {
    if (!m || !m[0]) return FALSE;
    return (_stricmp(m, "INTC") == 0 || _stricmp(m, "AMD") == 0 || _stricmp(m, "QCOM") == 0);
}

BOOL check_and_restrict_dedicated_tpm(PCCERT_CONTEXT ekLeaf, const TPM_HARDWARE_IDENTITY* hwId) {
    char san_mfg[8] = { 0 };
    char san_model[64] = { 0 };
    char ek_issuer[256] = { 0 };
    char ek_subject[256] = { 0 };

    if (ekLeaf) {
        extract_ek_san_tpm_info(ekLeaf, san_mfg, san_model);
        CertGetNameStringA(ekLeaf, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, NULL, ek_issuer, sizeof(ek_issuer));
        CertGetNameStringA(ekLeaf, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, ek_subject, sizeof(ek_subject));
    }

    const char* hw_mfg = (hwId && hwId->hasDirectCap) ? hwId->manufacturerIdText : "(unknown)";

    if (is_emulator_mfg_code(hw_mfg) || is_emulator_mfg_code(san_mfg)) {
        printf("[-] Virtualized or software TPM emulator detected (Mfg=%s / SAN=%s).\n", hw_mfg, san_mfg);
        return FALSE;
    }

    if (is_discrete_mfg_code(hw_mfg) || is_discrete_mfg_code(san_mfg)) {
        printf("[-] Dedicated/discrete hardware TPM detected (Mfg=%s, SAN=%s). Only CPU-integrated TPMs (Intel PTT / AMD fTPM / QCOM / Pluton) are permitted.\n",
            hw_mfg, san_mfg[0] ? san_mfg : "(none)");
        return FALSE;
    }

    if (hwId && hwId->pnpDiscreteIndicator) {
        printf("[-] Dedicated/discrete TPM PnP device ID detected (%s).\n", hwId->pnpHardwareIds);
        return FALSE;
    }

    if (hwId && hwId->hasAcpiTpm2Table && hwId->acpiStartMethod == 6) {
        printf("[-] Discrete SPI/LPC MMIO TIS interface detected (ACPI TPM2 StartMethod=6).\n");
        return FALSE;
    }

    if (strstr(ek_issuer, "Nuvoton") || strstr(ek_issuer, "Infineon") || strstr(ek_issuer, "OPTIGA") ||
        strstr(ek_issuer, "STMicro") || strstr(ek_issuer, "Atmel") || strstr(ek_issuer, "Nationz")) {
        printf("[-] Discrete TPM EK Issuer detected (%s).\n", ek_issuer);
        return FALSE;
    }

    if (hwId && hwId->hasDirectCap && _stricmp(hwId->manufacturerIdText, "MSFT") == 0) {
        BOOL is_pluton_hw = (hwId->acpiStartMethod == 12) ||
            (strstr(hwId->vendorString, "Pluton") != NULL) ||
            (strstr(hwId->vendorString, "HSP") != NULL) ||
            (strstr(ek_issuer, "Pluton") != NULL) ||
            (strstr(ek_subject, "Pluton") != NULL);
        if (!is_pluton_hw) {
            printf("[-] Non-Pluton MSFT TPM (possible Hyper-V vTPM or non-integrated TPM).\n");
            return FALSE;
        }
        return TRUE;
    }

    if (!is_integrated_mfg_code(hw_mfg) && !is_integrated_mfg_code(san_mfg)) {
        printf("[-] Unrecognized or non-integrated TPM manufacturer (Mfg=%s, SAN=%s).\n", hw_mfg, san_mfg);
        return FALSE;
    }

    if (hwId && hwId->hasDirectCap && san_mfg[0] && _stricmp(hwId->manufacturerIdText, san_mfg) != 0) {
        printf("[-] TPM hardware manufacturer (%s) disagrees with signed EK SAN (%s).\n",
            hwId->manufacturerIdText, san_mfg);
        return FALSE;
    }

    return TRUE;
}

int wmain(void) {
    const wchar_t* trustedTpmUrl = L"https://go.microsoft.com/fwlink/?linkid=2097925";
    BYTE* cab = NULL;
    DWORD cabSize = 0;
    TPMINFO info = { 0 };
    HCERTSTORE hCabStore = NULL;
    HCERTSTORE hRoots = NULL;
    HCERTSTORE hEkStore = NULL;
    HCERTSTORE hCandidateStore = NULL;
    PCCERT_CONTEXT ekLeaf = NULL;
    BOOL ok = FALSE;

    if (!is_admin()) {
        printf("[-] Program must run as administrator.\n");
        system("pause");
        return 1;
    }

    if (!download_and_verify_trusted_tpm_cab(trustedTpmUrl, &cab, &cabSize)) {
        fprintf(stderr, "[!] Failed to download or verify Authenticode signature on TrustedTpm.cab.\n");
        goto cleanup;
    }

    if (!extract_cab_from_memory(cab, cabSize)) {
        fprintf(stderr, "[-] CAB extraction failed.\n");
        goto cleanup;
    }

    if (!get_tpm_info_via_ncrypt(&info)) {
        fprintf(stderr, "[-] Could not obtain TPM information via NCrypt provider.\n");
        goto cleanup;
    }

    if (!info.ekPub || info.ekPubSize == 0) {
        printf("[-] This TPM has no active EK.\n");
        goto cleanup;
    }

    if (!parse_certs_from_extracted_files(&hCabStore)) {
        fprintf(stderr, "[-] Could not build trust store from extracted CAB contents.\n");
        goto cleanup;
    }

    if (!build_cab_trust_stores(hCabStore, &hRoots, NULL, NULL, NULL)) {
        fprintf(stderr, "[-] Could not extract root store from CAB certs.\n");
        goto cleanup;
    }

    hEkStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (hEkStore) {
        HCERTSTORE hNvStore = NULL;
        if (get_ek_cert_store_from_nvram(&hNvStore) && hNvStore) {
            merge_cert_store(hEkStore, hNvStore);
            CertCloseStore(hNvStore, 0);
        }
        else {
            printf("[-] Direct NV-RAM retrieval of EK certificates failed or empty. Merging PCP property...\n");
        }

        NCRYPT_PROV_HANDLE hProv = 0;
        if (NCryptOpenStorageProvider(&hProv, MS_PLATFORM_CRYPTO_PROVIDER, 0) == ERROR_SUCCESS) {
            HCERTSTORE hPcpStore = NULL;
            if (get_pcp_ek_cert_store(hProv, &hPcpStore) && hPcpStore) {
                merge_cert_store(hEkStore, hPcpStore);
                CertCloseStore(hPcpStore, 0);
            }
            NCryptFreeObject(hProv);
        }

        import_registry_ek_certs_to_store(hEkStore);
    }

    if (!hEkStore || is_cert_store_empty(hEkStore)) {
        printf("[-] This TPM has no EK certificate provisioned.\n");
        goto cleanup;
    }

    if (!build_candidate_issuer_store(hCabStore, hEkStore, &hCandidateStore)) {
        fprintf(stderr, "[-] Could not build candidate issuer store.\n");
        goto cleanup;
    }

    {
        PCCERT_CONTEXT c = NULL;
        while ((c = CertEnumCertificatesInStore(hEkStore, c)) != NULL) {
            BYTE* matchedEkPub = NULL;
            DWORD matchedEkPubSize = 0;
            const BYTE* useEkPub = info.ekPub;
            DWORD useEkPubSize = info.ekPubSize;

            if (tpm_find_matching_ek_pub(c, &matchedEkPub, &matchedEkPubSize) && matchedEkPub) {
                useEkPub = matchedEkPub;
                useEkPubSize = matchedEkPubSize;
            }

            if (verify_ek_by_manual_chain(c, useEkPub, useEkPubSize, hRoots, hCabStore, hCandidateStore, &ekLeaf)) {
                if (matchedEkPub) free(matchedEkPub);
                ok = TRUE;
                CertFreeCertificateContext(c);
                c = NULL;
                break;
            }

            if (matchedEkPub) free(matchedEkPub);
        }
        if (c) {
            CertFreeCertificateContext(c);
            c = NULL;
        }
    }

    if (!ok) {
        printf("\n[-] Result: TPM is NOT trusted (EK failed Microsoft PKI validation).\n");
        goto cleanup;
    }

    if (!ekLeaf) {
        fprintf(stderr, "[-] Result: Verified EK leaf context is missing.\n");
        ok = FALSE;
        goto cleanup;
    }

    if (!detect_tpm_passthrough(ekLeaf)) {
        printf("[-] Result: Virtualized, proxied, or spoofed TPM detected by attestation.\n");
        ok = FALSE;
    }
    else {
        TPM_HARDWARE_IDENTITY hwId = { 0 };
        tpm_read_hardware_identity(&hwId);
        if (!check_and_restrict_dedicated_tpm(ekLeaf, &hwId)) {
            printf("[-] Result: Dedicated/discrete or non-integrated TPM rejected by policy.\n");
            ok = FALSE;
        }
        else {
            printf("[+] Result: TPM is legit.\n");
        }
    }

cleanup:
    if (ekLeaf) CertFreeCertificateContext(ekLeaf);
    if (hCandidateStore) CertCloseStore(hCandidateStore, 0);
    if (hEkStore) CertCloseStore(hEkStore, 0);
    if (hRoots) CertCloseStore(hRoots, 0);
    if (hCabStore) CertCloseStore(hCabStore, 0);
    if (info.ekPub) free(info.ekPub);
    free_filelist(&g_extracted);
    if (cab) free(cab);


    printf("Version: v5.4-experimental\n");
    system("pause");
    return ok ? 0 : 1;
}