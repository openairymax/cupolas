// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/**
 * @file cupolas_vault_io.c
 * @brief Import/export domain: encrypted vault export and import.
 *
 *        Container layout (v3, AES-256-GCM per entry, 12B nonce derived from
 *        the entry index so a fixed per-file IV never reuses a nonce):
 *
 *          header : magic(4) | version(4) | file_salt(32) | export_time |
 *                   agent_id_len | agent_id | cred_count(4)
 *          entry  : id_len | cred_id | type(4) | plain_len | cipher_len |
 *                   ciphertext(cipher_len) | file_tag(16) | iv(16) |
 *                   tag(16) | salt(32) | acl | metadata
 *
 *        plain_len   = entry->encrypted_len, i.e. the master-key ciphertext
 *                      being re-wrapped here (GCM keeps length, so
 *                      cipher_len == plain_len and must match on import).
 *        file_tag    = GCM tag of this export-layer encryption.
 *        iv/tag/salt = the entry's at-rest parameters. tag was introduced in
 *                      v3: retrieve() feeds it to EVP_CTRL_GCM_SET_TAG, so a
 *                      v2 container (no tag) can never yield a retrievable
 *                      entry after import.
 *
 *        v1 (CBC) and v2 containers are rejected with cupolas_ERR_NOT_SUPPORTED
 *        instead of the previous silent behaviour (v2: one length field short
 *        of the writer → 0 entries; v1: undecryptable entries under the GCM
 *        in-memory cipher).
 */

#include "airy_memory.h"
#include "cupolas_vault_internal.h"

#include "logging.h"

int cupolas_vault_export(cupolas_vault_t *vault, const char *export_path, const char *password,
                         const char *agent_id)
{
    if (!vault || !export_path || !password) {
        return AIRY_ERR_UNKNOWN;
    }

    if (vault->is_locked) {
        return cupolas_ERR_INVALID_PARAM;
    }

#define VAULT_FWRITE(ptr, sz, cnt, fp)           \
    do {                                         \
        if (fwrite(ptr, sz, cnt, fp) != (cnt)) { \
            goto export_fail;                    \
        }                                        \
    } while (0)

#ifdef CUPOLAS_USE_OPENSSL
    FILE *f = fopen(export_path, "wb");
    if (!f) {
        return cupolas_ERR_NULL_POINTER;
    }

    uint8_t file_salt[SALT_SIZE] = {0};
    if (RAND_bytes(file_salt, SALT_SIZE) != 1) {
        fclose(f);
        return cupolas_ERR_OUT_OF_MEMORY;
    }

    uint8_t derived_key_iv[AES_KEY_SIZE + AES_IV_SIZE] = {0};

    if (PKCS5_PBKDF2_HMAC(password, strlen(password), file_salt, SALT_SIZE, 100000, EVP_sha256(),
                          AES_KEY_SIZE + AES_IV_SIZE, derived_key_iv) != 1) {
        fclose(f);
        remove(export_path);
        return cupolas_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t *derived_key = derived_key_iv;
    uint8_t *derived_iv = derived_key_iv + AES_KEY_SIZE;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        fclose(f);
        remove(export_path);
        return cupolas_ERR_NOT_FOUND;
    }

#if VAULT_VERSION >= 2
    /* v2：AES-256-GCM。nonce 12B，每条消息在循环内独立派生（SHA256
     * (序号||file_iv)），防同 key+nonce 重用；tag 逐条写入提供完整性。 */
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        fclose(f);
        remove(export_path);
        return cupolas_ERR_ALREADY_EXISTS;
    }
#else
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, derived_key, derived_iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        fclose(f);
        remove(export_path);
        return cupolas_ERR_ALREADY_EXISTS;
    }
#endif

    /* 跨迭代持有：VAULT_FWRITE 失败路径经 export_fail 统一释放，此前
     * 分配后的写失败分支（cipher_len/密文/tag/iv/salt/acl/metadata）均
     * 直接跳转而不释放本条密文缓冲。必须先于首个 VAULT_FWRITE 声明并
     * 置空：goto 跳过初始化会让 export_fail 释放悬空指针。 */
    uint8_t *encrypted_buf = NULL;

    uint32_t magic = VAULT_MAGIC;
    uint32_t version = VAULT_VERSION;
    VAULT_FWRITE(&magic, sizeof(magic), 1, f);
    VAULT_FWRITE(&version, sizeof(version), 1, f);
    VAULT_FWRITE(file_salt, SALT_SIZE, 1, f);

    time_t now = time(NULL);
    VAULT_FWRITE(&now, sizeof(time_t), 1, f);

    if (agent_id) {
        size_t agent_len = strlen(agent_id);
        VAULT_FWRITE(&agent_len, sizeof(size_t), 1, f);
        VAULT_FWRITE(agent_id, 1, agent_len, f);
    } else {
        size_t zero = 0;
        VAULT_FWRITE(&zero, sizeof(size_t), 1, f);
    }

    uint32_t cred_count = (uint32_t)vault->entry_count;
    VAULT_FWRITE(&cred_count, sizeof(uint32_t), 1, f);

    for (size_t i = 0; i < vault->entry_count; i++) {
        credential_entry_t *entry = &vault->entries[i];

        size_t id_len = strlen(entry->cred_id);
        VAULT_FWRITE(&id_len, sizeof(size_t), 1, f);
        VAULT_FWRITE(entry->cred_id, 1, id_len, f);

        VAULT_FWRITE(&entry->type, sizeof(cupolas_vault_cred_type_t), 1, f);
        VAULT_FWRITE(&entry->encrypted_len, sizeof(size_t), 1, f);

        int out_len = 0;
        int final_len = 0;
        encrypted_buf = (uint8_t *)AIRY_MALLOC(entry->encrypted_len + AES_BLOCK_SIZE);
#if VAULT_VERSION >= 2
        /* 每条消息独立 nonce = SHA256(序号_LE || file_iv)[0..11]：
         * GCM 下共用 key+nonce 会彻底破坏机密性，严禁沿用 CBC 时代的
         * 单一 file_iv。 */
        uint8_t entry_nonce[12];
        uint8_t nonce_digest[32];
        uint8_t nonce_src[sizeof(uint32_t) + AES_IV_SIZE];
        uint32_t entry_idx_le = (uint32_t)i;
        AIRY_MEMCPY(nonce_src, &entry_idx_le, sizeof(entry_idx_le));
        AIRY_MEMCPY(nonce_src + sizeof(entry_idx_le), derived_iv, AES_IV_SIZE);
        SHA256(nonce_src, sizeof(nonce_src), nonce_digest);
        AIRY_MEMCPY(entry_nonce, nonce_digest, sizeof(entry_nonce));

        if (!encrypted_buf ||
            EVP_EncryptInit_ex(ctx, NULL, NULL, derived_key, entry_nonce) != 1 ||
            EVP_EncryptUpdate(ctx, encrypted_buf, &out_len, entry->encrypted_data,
                              entry->encrypted_len) != 1) {
#else
        if (!encrypted_buf || EVP_EncryptUpdate(ctx, encrypted_buf, &out_len, entry->encrypted_data,
                                                entry->encrypted_len) != 1) {
#endif
            AIRY_FREE(encrypted_buf);
            EVP_CIPHER_CTX_free(ctx);
            fclose(f);
            remove(export_path);
            return cupolas_ERR_TIMEOUT;
        }

        if (EVP_EncryptFinal_ex(ctx, encrypted_buf + out_len, &final_len) != 1) {
            AIRY_FREE(encrypted_buf);
            EVP_CIPHER_CTX_free(ctx);
            fclose(f);
            remove(export_path);
            return cupolas_ERR_NOT_SUPPORTED;
        }

        size_t total_encrypted = out_len + final_len;
        VAULT_FWRITE(&total_encrypted, sizeof(size_t), 1, f);
        VAULT_FWRITE(encrypted_buf, 1, total_encrypted, f);
#if VAULT_VERSION >= 2
        {
            uint8_t file_tag[AES_GCM_TAG_SIZE];
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, AES_GCM_TAG_SIZE, file_tag) != 1) {
                AIRY_FREE(encrypted_buf);
                EVP_CIPHER_CTX_free(ctx);
                fclose(f);
                remove(export_path);
                return cupolas_ERR_ALREADY_EXISTS;
            }
            VAULT_FWRITE(file_tag, 1, AES_GCM_TAG_SIZE, f);
        }
#endif
        AIRY_FREE(encrypted_buf);
        encrypted_buf = NULL;

        VAULT_FWRITE(entry->iv, AES_IV_SIZE, 1, f);
        /* v3：随 iv/salt 一并导出条目自身的 GCM tag——retrieve() 以 SET_TAG
         * 解密内存态密文，缺它则导入后的条目全部不可解。 */
        VAULT_FWRITE(entry->tag, AES_GCM_TAG_SIZE, 1, f);
        VAULT_FWRITE(entry->salt, SALT_SIZE, 1, f);

        VAULT_FWRITE(&entry->acl.count, sizeof(size_t), 1, f);
        for (size_t k = 0; k < entry->acl.count; k++) {
            size_t agent_id_len =
                entry->acl.entries[k].agent_id ? strlen(entry->acl.entries[k].agent_id) : 0;
            VAULT_FWRITE(&agent_id_len, sizeof(size_t), 1, f);
            if (agent_id_len > 0) {
                VAULT_FWRITE(entry->acl.entries[k].agent_id, 1, agent_id_len, f);
            }
            VAULT_FWRITE(&entry->acl.entries[k].operations, sizeof(uint32_t), 1, f);
            VAULT_FWRITE(&entry->acl.entries[k].expires_at, sizeof(uint64_t), 1, f);
            VAULT_FWRITE(&entry->acl.entries[k].access_count, sizeof(uint32_t), 1, f);
            VAULT_FWRITE(&entry->acl.entries[k].max_access_count, sizeof(uint32_t), 1, f);
        }

        {
            const char *meta_fields[] = {entry->metadata.cred_id, entry->metadata.description,
                                         entry->metadata.service, entry->metadata.account};
            for (int m = 0; m < 4; m++) {
                size_t field_len = meta_fields[m] ? strlen(meta_fields[m]) : 0;
                VAULT_FWRITE(&field_len, sizeof(size_t), 1, f);
                if (field_len > 0) {
                    VAULT_FWRITE(meta_fields[m], 1, field_len, f);
                }
            }
            VAULT_FWRITE(&entry->metadata.type, sizeof(cupolas_vault_cred_type_t), 1, f);
            VAULT_FWRITE(&entry->metadata.created_at, sizeof(uint64_t), 1, f);
            VAULT_FWRITE(&entry->metadata.updated_at, sizeof(uint64_t), 1, f);
            VAULT_FWRITE(&entry->metadata.expires_at, sizeof(uint64_t), 1, f);
            VAULT_FWRITE(&entry->metadata.is_accessible, sizeof(bool), 1, f);
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    fclose(f);

    if (vault->config.enable_audit) {
        AIRY_LOG_INFO("[VAULT] Export completed: %zu credentials to %s", vault->entry_count,
                 export_path);
    }

    return 0;

export_fail:
    AIRY_FREE(encrypted_buf);
    EVP_CIPHER_CTX_free(ctx);
    fclose(f);
    remove(export_path);
    return cupolas_ERR_UNKNOWN;

#else
    (void)agent_id;
    return cupolas_VAULT_ERR_CRYPTO_UNAVAILABLE;
#endif
}

#ifdef CUPOLAS_USE_OPENSSL
/* 读定长标量；短读返回 false。 */
static bool vault_read_scalar(FILE *f, void *dst, size_t size)
{
    return fread(dst, size, 1, f) == 1;
}

/* 读「长度前缀字符串」：len 字段 + 正文，正文补 NUL。len 为 0 时 *out 置
 * NULL（对应导出侧可空字段）。超上限、短读或分配失败返回 false 且 *out
 * 为 NULL——此前短读后仍对已释放的缓冲写 s[len] = '\0'。 */
static bool vault_read_lpstring(FILE *f, size_t max_len, char **out)
{
    size_t len = 0;
    *out = NULL;
    if (!vault_read_scalar(f, &len, sizeof(len)) || len > max_len)
        return false;
    if (len == 0)
        return true;

    char *s = (char *)AIRY_MALLOC(len + 1);
    if (!s)
        return false;
    if (fread(s, 1, len, f) != len) {
        AIRY_FREE(s);
        return false;
    }
    s[len] = '\0';
    *out = s;
    return true;
}

/* 释放条目内的堆资源并清零（不释放条目本身）。 */
static void vault_entry_release(credential_entry_t *e)
{
    AIRY_FREE(e->cred_id);
    AIRY_FREE(e->encrypted_data);
    if (e->acl.entries) {
        for (size_t k = 0; k < e->acl.count; k++)
            AIRY_FREE(e->acl.entries[k].agent_id);
        AIRY_FREE(e->acl.entries);
    }
    AIRY_FREE(e->metadata.cred_id);
    AIRY_FREE(e->metadata.description);
    AIRY_FREE(e->metadata.service);
    AIRY_FREE(e->metadata.account);
    AIRY_MEMSET(e, 0, sizeof(*e));
}
#endif

int cupolas_vault_import(cupolas_vault_t *vault, const char *import_path, const char *password,
                         const char *agent_id)
{
    if (!vault || !import_path || !password) {
        return AIRY_ERR_UNKNOWN;
    }

    if (vault->is_locked) {
        return cupolas_ERR_INVALID_PARAM;
    }

#ifdef CUPOLAS_USE_OPENSSL
    FILE *f = fopen(import_path, "rb");
    if (!f) {
        return cupolas_ERR_NULL_POINTER;
    }

    uint32_t magic = 0;
    if (fread(&magic, sizeof(uint32_t), 1, f) != 1 || magic != VAULT_MAGIC) {
        fclose(f);
        return cupolas_ERR_OUT_OF_MEMORY;
    }

    uint32_t version = 0;
    if (fread(&version, sizeof(uint32_t), 1, f) != 1 || version > VAULT_VERSION) {
        fclose(f);
        return cupolas_ERR_BUFFER_TOO_SMALL;
    }

    /* v1（CBC，无逐条 tag）与 v2（GCM 容器但不写 entry->tag）容器的条目
     * 导入后都无法在 GCM 内存态解密——retrieve() 以 entry->tag 做 SET_TAG。
     * 此前表现为静默导入 0 条（v2 少读一个长度字段）或导入后全部不可解
     * （v1）。明确拒绝，提示从源库重新导出。 */
    if (version < VAULT_VERSION) {
        AIRY_LOG_ERROR("[VAULT] Import: container version %u unsupported by v%u build "
                       "(entries carry no at-rest tag); re-export from the source vault",
                       (unsigned)version, (unsigned)VAULT_VERSION);
        fclose(f);
        return cupolas_ERR_NOT_SUPPORTED;
    }

    uint8_t file_salt[SALT_SIZE] = {0};
    if (fread(file_salt, SALT_SIZE, 1, f) != 1) {
        fclose(f);
        return cupolas_ERR_NOT_FOUND;
    }

    time_t export_time = 0;
    if (fread(&export_time, sizeof(time_t), 1, f) != 1) {
        fclose(f);
        return cupolas_ERR_NOT_FOUND;
    }

    size_t agent_len = 0;
    if (fread(&agent_len, sizeof(size_t), 1, f) != 1) {
        fclose(f);
        return cupolas_ERR_NOT_FOUND;
    }
    if (agent_len > 0 && agent_len < 65536) {
        char *file_agent_id = (char *)AIRY_MALLOC(agent_len + 1);
        if (file_agent_id) {
            if (fread(file_agent_id, 1, agent_len, f) != agent_len) {
                AIRY_FREE(file_agent_id);
                fclose(f);
                return cupolas_ERR_NOT_FOUND;
            }
            file_agent_id[agent_len] = '\0';
            AIRY_FREE(file_agent_id);
        } else {
            fseek(f, agent_len, SEEK_CUR);
        }
    } else if (agent_len >= 65536) {
        fclose(f);
        return cupolas_ERR_NOT_FOUND;
    }

    uint32_t cred_count = 0;
    if (fread(&cred_count, sizeof(uint32_t), 1, f) != 1) {
        fclose(f);
        return cupolas_ERR_ALREADY_EXISTS;
    }

    uint8_t derived_key_iv[AES_KEY_SIZE + AES_IV_SIZE] = {0};

    if (PKCS5_PBKDF2_HMAC(password, strlen(password), file_salt, SALT_SIZE, 100000, EVP_sha256(),
                          AES_KEY_SIZE + AES_IV_SIZE, derived_key_iv) != 1) {
        fclose(f);
        return cupolas_ERR_TIMEOUT;
    }

    uint8_t *derived_key = derived_key_iv;
    uint8_t *derived_iv = derived_key_iv + AES_KEY_SIZE;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        fclose(f);
        return cupolas_ERR_NOT_SUPPORTED;
    }

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        fclose(f);
        return cupolas_ERR_UNKNOWN;
    }

    size_t imported = 0;

    for (uint32_t i = 0; i < cred_count; i++) {
        credential_entry_t e;
        AIRY_MEMSET(&e, 0, sizeof(e));
        uint8_t *enc_data = NULL;
        uint8_t *decrypted = NULL;
        uint8_t file_tag[AES_GCM_TAG_SIZE];
        size_t plain_len = 0;
        size_t cipher_len = 0;

        /* v3 条目：id | type | plain_len | cipher_len | ciphertext | file_tag |
         * iv | tag | salt | acl | metadata。cipher_len == plain_len（GCM 不改
         * 长度）先验，再按 cipher_len 分配与读取。 */
        if (!vault_read_lpstring(f, VAULT_IMPORT_MAX_ID_LEN, &e.cred_id) || !e.cred_id ||
            !vault_read_scalar(f, &e.type, sizeof(e.type)) ||
            !vault_read_scalar(f, &plain_len, sizeof(plain_len)) ||
            !vault_read_scalar(f, &cipher_len, sizeof(cipher_len)) ||
            plain_len > VAULT_IMPORT_MAX_ENC_LEN || cipher_len != plain_len) {
            AIRY_LOG_WARN("[VAULT] Import: entry %u malformed (id/lengths)", (unsigned)i);
            goto entry_fail;
        }

        if (cipher_len > 0) {
            enc_data = (uint8_t *)AIRY_MALLOC(cipher_len);
            if (!enc_data || fread(enc_data, 1, cipher_len, f) != cipher_len) {
                AIRY_LOG_WARN("[VAULT] Import: entry %u truncated ciphertext", (unsigned)i);
                goto entry_fail;
            }
        }

        if (!vault_read_scalar(f, file_tag, sizeof(file_tag)) ||
            !vault_read_scalar(f, e.iv, sizeof(e.iv)) ||
            !vault_read_scalar(f, e.tag, sizeof(e.tag)) ||
            !vault_read_scalar(f, e.salt, sizeof(e.salt))) {
            AIRY_LOG_WARN("[VAULT] Import: entry %u truncated (tag/iv/salt)", (unsigned)i);
            goto entry_fail;
        }

        {
            uint8_t entry_nonce[12];
            uint8_t nonce_digest[32];
            uint8_t nonce_src[sizeof(uint32_t) + AES_IV_SIZE];
            uint32_t entry_idx_le = i;
            AIRY_MEMCPY(nonce_src, &entry_idx_le, sizeof(entry_idx_le));
            AIRY_MEMCPY(nonce_src + sizeof(entry_idx_le), derived_iv, AES_IV_SIZE);
            SHA256(nonce_src, sizeof(nonce_src), nonce_digest);
            AIRY_MEMCPY(entry_nonce, nonce_digest, sizeof(entry_nonce));

            int out_len = 0;
            int final_len = 0;
            decrypted = (uint8_t *)AIRY_MALLOC(cipher_len + AES_BLOCK_SIZE);
            if (!decrypted ||
                EVP_DecryptInit_ex(ctx, NULL, NULL, derived_key, entry_nonce) != 1 ||
                EVP_DecryptUpdate(ctx, decrypted, &out_len, enc_data, (int)cipher_len) != 1 ||
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, AES_GCM_TAG_SIZE, file_tag) != 1 ||
                EVP_DecryptFinal_ex(ctx, decrypted + out_len, &final_len) != 1) {
                /* tag 失配 = 口令错误或容器被篡改。后续条目同样不可信，且
                 * 流位置已不在条目边界——此前 continue 会把残字节当下一条
                 * 解析。停止导入，返回已成功条数。 */
                AIRY_LOG_WARN("[VAULT] Import: entry %u tag mismatch (wrong password or "
                              "tampered container); stopping at %zu imported",
                              (unsigned)i, imported);
                goto entry_fail;
            }
            if ((size_t)(out_len + final_len) != plain_len) {
                AIRY_LOG_WARN("[VAULT] Import: entry %u length mismatch", (unsigned)i);
                goto entry_fail;
            }
        }

        /* ACL */
        size_t acl_count = 0;
        if (!vault_read_scalar(f, &acl_count, sizeof(acl_count)) ||
            acl_count > MAX_ACL_ENTRIES_PER_CREDENTIAL) {
            AIRY_LOG_WARN("[VAULT] Import: entry %u malformed acl count", (unsigned)i);
            goto entry_fail;
        }
        e.acl.count = acl_count;
        if (acl_count > 0) {
            e.acl.entries =
                (cupolas_vault_acl_entry_t *)AIRY_CALLOC(acl_count, sizeof(*e.acl.entries));
            if (!e.acl.entries)
                goto entry_fail;
            for (size_t k = 0; k < acl_count; k++) {
                cupolas_vault_acl_entry_t *a = &e.acl.entries[k];
                if (!vault_read_lpstring(f, VAULT_IMPORT_MAX_FIELD_LEN, &a->agent_id) ||
                    !vault_read_scalar(f, &a->operations, sizeof(a->operations)) ||
                    !vault_read_scalar(f, &a->expires_at, sizeof(a->expires_at)) ||
                    !vault_read_scalar(f, &a->access_count, sizeof(a->access_count)) ||
                    !vault_read_scalar(f, &a->max_access_count, sizeof(a->max_access_count))) {
                    AIRY_LOG_WARN("[VAULT] Import: entry %u truncated acl[%zu]", (unsigned)i, k);
                    goto entry_fail;
                }
            }
        }

        /* metadata */
        if (!vault_read_lpstring(f, VAULT_IMPORT_MAX_FIELD_LEN, &e.metadata.cred_id) ||
            !vault_read_lpstring(f, VAULT_IMPORT_MAX_FIELD_LEN, &e.metadata.description) ||
            !vault_read_lpstring(f, VAULT_IMPORT_MAX_FIELD_LEN, &e.metadata.service) ||
            !vault_read_lpstring(f, VAULT_IMPORT_MAX_FIELD_LEN, &e.metadata.account) ||
            !vault_read_scalar(f, &e.metadata.type, sizeof(e.metadata.type)) ||
            !vault_read_scalar(f, &e.metadata.created_at, sizeof(e.metadata.created_at)) ||
            !vault_read_scalar(f, &e.metadata.updated_at, sizeof(e.metadata.updated_at)) ||
            !vault_read_scalar(f, &e.metadata.expires_at, sizeof(e.metadata.expires_at)) ||
            !vault_read_scalar(f, &e.metadata.is_accessible, sizeof(e.metadata.is_accessible))) {
            AIRY_LOG_WARN("[VAULT] Import: entry %u truncated metadata", (unsigned)i);
            goto entry_fail;
        }

        if (vault->entry_count >= vault->entry_capacity) {
            size_t new_cap =
                vault->entry_capacity ? vault->entry_capacity * 2 : VAULT_OOM_PREALLOC_SLOTS;
            credential_entry_t *new_entries = (credential_entry_t *)AIRY_REALLOC(
                vault->entries, new_cap * sizeof(credential_entry_t));
            if (!new_entries)
                goto entry_fail;
            vault->entries = new_entries;
            vault->entry_capacity = new_cap;
        }

        if (plain_len > 0) {
            e.encrypted_data = (uint8_t *)AIRY_MALLOC(plain_len);
            if (!e.encrypted_data)
                goto entry_fail;
            AIRY_MEMCPY(e.encrypted_data, decrypted, plain_len);
        }
        e.encrypted_len = plain_len;

        vault->entries[vault->entry_count++] = e;
        imported++;

        AIRY_FREE(enc_data);
        AIRY_FREE(decrypted);
        continue;

    entry_fail:
        AIRY_FREE(enc_data);
        AIRY_FREE(decrypted);
        vault_entry_release(&e);
        break;
    }

    EVP_CIPHER_CTX_free(ctx);
    fclose(f);

    if (vault->config.enable_audit) {
        AIRY_LOG_INFO("[VAULT] Import completed: %zu credentials from %s", imported, import_path);
    }

    return (int)imported;
#else
    if (!password || !agent_id)
        return cupolas_VAULT_ERR_INVALID;

    FILE *f = fopen(import_path, "r");
    if (!f)
        return cupolas_ERR_NULL_POINTER;

    char line[1024];
    size_t imported = 0;
    bool in_entry = false;
    char current_id[256] = {0};

    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = '\0';

        if (line[0] == '[' && line[strlen(line) - 1] == ']') {
            if (in_entry && current_id[0]) {
                if (vault->entry_count < vault->entry_capacity) {
                    credential_entry_t *entry = &vault->entries[vault->entry_count];
                    entry->cred_id = AIRY_STRDUP(current_id);
                    entry->type = 0;
                    entry->encrypted_data = NULL;
                    entry->encrypted_len = 0;
                    AIRY_MEMSET(&entry->acl, 0, sizeof(entry->acl));
                    AIRY_MEMSET(&entry->metadata, 0, sizeof(entry->metadata));
                    vault->entry_count++;
                    imported++;
                }
            }
            AIRY_STRNCPY_TERM(current_id, line + 1, sizeof(current_id));
            in_entry = true;
        }
    }

    if (in_entry && current_id[0] && vault->entry_count < vault->entry_capacity) {
        credential_entry_t *entry = &vault->entries[vault->entry_count];
        entry->cred_id = AIRY_STRDUP(current_id);
        entry->type = 0;
        entry->encrypted_data = NULL;
        entry->encrypted_len = 0;
        AIRY_MEMSET(&entry->acl, 0, sizeof(entry->acl));
        AIRY_MEMSET(&entry->metadata, 0, sizeof(entry->metadata));
        vault->entry_count++;
        imported++;
    }

    fclose(f);
    return (int)imported;
#endif
}
