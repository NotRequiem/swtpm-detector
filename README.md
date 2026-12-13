### 1. Compiling with MSVC
*If using Visual Studio, just open the solution file and click on Build. If not, run:*
```cmd
cl.exe /O2 /MD main.c downloader.c cab_extractor.c crypto_helper.c tpm_info.c tpm_passthrough.c /Fe:tpm-verify.exe
```

### 2. Compiling with GCC / MinGW-w64
*Run the following command in your terminal or MSYS2 environment:*
```bash
gcc -O3 -municode main.c downloader.c cab_extractor.c crypto_helper.c tpm_info.c tpm_passthrough.c -o tpm-verify.exe -lwinhttp -lcrypt32 -lcabinet -ladvapi32 -lncrypt -ltbs -lbcrypt
```

---

## Disclaimers
Bypassing this program by directly tamper (hook/modify memory, etc) with it is not a valid bypass, because a detector could leverage the same methods demonstrated here using remote attestation.

TPMs without EKs exist, and there are legitimate purposes for regenerating them. Extra policy is needed. Developers using this idea may decide to block TPMs without EK or modified EKs, other people may decide to just flag/log it as a suspicious signal for future manual verification, others may decide to do extra checks, and others may decide to allow the TPM.
