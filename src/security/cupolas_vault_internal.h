// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file cupolas_vault_internal.h
 * @brief Vault internal shared definitions: constants, internal structures,
 *        and cross-file helper declarations.
 */

#ifndef CUPOLAS_VAULT_INTERNAL_H
#define CUPOLAS_VAULT_INTERNAL_H

#include "error.h"
#include "cupolas.h"
#include "cupolas_vault.h"

#include "platform.h"
#include "atomic_compat.h"
#include "cupolas_error.h"
#include "logging.h"
#include "airy_memory.h"
#include "utils/cupolas_utils.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef CUPOLAS_USE_OPENSSL
#include <openssl/aes.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#endif

#define VAULT_MAGIC 0x564C5453 /* "VLTS" */
/* v3：在 v2（AES-256-GCM per-entry tag、12B 序号派生 nonce）基础上，导出
 * 容器随 iv/salt 一并携带条目自身的 GCM tag——retrieve() 以 SET_TAG 解密，
 * v2 容器缺它，导入后的条目全部不可解。v1（CBC）与 v2 容器导入时明确拒绝
 * （cupolas_ERR_NOT_SUPPORTED），不再静默导入 0 条。 */
#define VAULT_VERSION 3
#define MAX_CREDENTIALS 1024
#define AES_KEY_SIZE 32
#define AES_IV_SIZE 16
#define AES_GCM_TAG_SIZE 16
#define SALT_SIZE 32
#define MAX_ACL_ENTRIES_PER_CREDENTIAL 64
/* 导入长度上限：容器内长度字段此前无上限，损坏/恶意文件可经
 * AIRY_MALLOC(id_len)/AIRY_MALLOC(enc_len) 触发巨额分配。 */
#define VAULT_IMPORT_MAX_ID_LEN 4096u
/* agent_id / metadata 字符串上限（与旧导入路径的 65536 上限一致）。 */
#define VAULT_IMPORT_MAX_FIELD_LEN 65535u
#define VAULT_IMPORT_MAX_ENC_LEN (1024u * 1024u)

#define VAULT_OOM_PREALLOC_SLOTS 16
#define VAULT_OOM_PREALLOC_DATA_SIZE 4096

typedef struct {
    char *cred_id;
    cupolas_vault_cred_type_t type;
    uint8_t *encrypted_data;
    size_t encrypted_len;
    uint8_t iv[AES_IV_SIZE];
    uint8_t tag[AES_GCM_TAG_SIZE];
    uint8_t salt[SALT_SIZE];
    cupolas_vault_acl_t acl;
    cupolas_vault_metadata_t metadata;
} credential_entry_t;

struct cupolas_vault {
    char *vault_id;
    bool is_locked;
    uint8_t master_key[AES_KEY_SIZE];
    credential_entry_t *entries;
    size_t entry_count;
    size_t entry_capacity;
    airy_rwlock_t lock;
    cupolas_vault_config_t config;
};

typedef struct {
    atomic_int initialized;
    cupolas_vault_config_t default_config;
    airy_rwlock_t global_lock;
} vault_global_ctx_t;

credential_entry_t *find_entry(cupolas_vault_t *vault, const char *cred_id);

#endif /* CUPOLAS_VAULT_INTERNAL_H */
