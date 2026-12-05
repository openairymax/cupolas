// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0

/*
 *
 * test_cupolas_vault.c - Vault Module Unit Tests
 */

#include "platform.h"
#include "security/cupolas_error.h"
#include "security/cupolas_vault.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int tests_run = 0;
static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) static void name(void)
#define RUN_TEST(name)                        \
    do {                                      \
        int _failed_before = tests_failed;    \
        tests_run++;                          \
        printf("Running %s... ", #name);      \
        name();                               \
        if (tests_failed > _failed_before)    \
            printf("FAILED\n");               \
        else {                                \
            tests_passed++;                   \
            printf("PASSED\n");               \
        }                                     \
    } while (0)

#define ASSERT(condition, message)           \
    do {                                     \
        if (!(condition)) {                  \
            printf("FAILED: %s\n", message); \
            tests_failed++;                  \
            return;                          \
        }                                    \
    } while (0)

static cupolas_vault_t *g_vault = NULL;

static int setup_vault(void)
{
    int result = cupolas_vault_init(NULL);
    if (result != 0)
        return result;

    result = cupolas_vault_open("test_vault", "test_password", &g_vault);
    return result;
}

static void teardown_vault(void)
{
    if (g_vault) {
        cupolas_vault_close(g_vault);
        g_vault = NULL;
    }
    cupolas_vault_cleanup();
}

TEST(test_vault_init_cleanup)
{
    int result = cupolas_vault_init(NULL);
    ASSERT(result == 0, "Vault init should succeed");
    cupolas_vault_cleanup();
}

TEST(test_vault_open_close)
{
    int result = cupolas_vault_init(NULL);
    ASSERT(result == 0, "Vault init should succeed");

    cupolas_vault_t *vault = NULL;
    result = cupolas_vault_open("test_open_close", "password123", &vault);
    ASSERT(result == 0, "Vault open should succeed");
    ASSERT(vault != NULL, "Vault context should not be NULL");

    cupolas_vault_close(vault);
    cupolas_vault_cleanup();
}

TEST(test_vault_store_and_retrieve)
{
    int result = setup_vault();
    ASSERT(result == 0, "Vault setup should succeed");

    const char *cred_id = "test_secret_1";
    const uint8_t *secret = (const uint8_t *)"my_secret_value";
    size_t secret_len = strlen((const char *)secret);

    int store_result = cupolas_vault_store(g_vault, cred_id, CUPOLAS_VAULT_CRED_PASSWORD, secret,
                                           secret_len, NULL);
    ASSERT(store_result == 0, "Store secret should succeed");

    /* vault 默认拒绝无 ACL 的访问：先授予 test_agent READ 权限再检索 */
    int grant_result = cupolas_vault_grant_access(g_vault, cred_id, "test_agent",
                                                  CUPOLAS_VAULT_OP_READ, 0);
    ASSERT(grant_result == 0, "Grant READ access should succeed");

    uint8_t retrieved[256];
    size_t retrieved_len = sizeof(retrieved);
    int retrieve_result =
        cupolas_vault_retrieve(g_vault, cred_id, "test_agent", retrieved, &retrieved_len);
    ASSERT(retrieve_result == 0, "Retrieve secret should succeed");
    ASSERT(retrieved_len == secret_len, "Retrieved length should match");
    ASSERT(memcmp(retrieved, secret, retrieved_len) == 0, "Retrieved value should match");

    teardown_vault();
}

TEST(test_vault_store_duplicate_id)
{
    int result = setup_vault();
    ASSERT(result == 0, "Vault setup should succeed");

    const char *cred_id = "test_secret_dup";
    const uint8_t *secret1 = (const uint8_t *)"first_value";
    const uint8_t *secret2 = (const uint8_t *)"second_value";

    int result1 = cupolas_vault_store(g_vault, cred_id, CUPOLAS_VAULT_CRED_PASSWORD, secret1,
                                      strlen((const char *)secret1), NULL);
    ASSERT(result1 == 0, "First store should succeed");

    int result2 = cupolas_vault_store(g_vault, cred_id, CUPOLAS_VAULT_CRED_PASSWORD, secret2,
                                      strlen((const char *)secret2), NULL);
    ASSERT(result2 == 0, "Duplicate ID should update (idempotent store)");

    teardown_vault();
}

TEST(test_vault_retrieve_nonexistent)
{
    int result = setup_vault();
    ASSERT(result == 0, "Vault setup should succeed");

    uint8_t buffer[256];
    size_t len = sizeof(buffer);
    int retrieve_result =
        cupolas_vault_retrieve(g_vault, "nonexistent_id", "test_agent", buffer, &len);
    ASSERT(retrieve_result != 0, "Retrieve nonexistent should fail");

    teardown_vault();
}

TEST(test_vault_delete)
{
    int result = setup_vault();
    ASSERT(result == 0, "Vault setup should succeed");

    const char *cred_id = "to_be_deleted";
    const uint8_t *secret = (const uint8_t *)"delete_me";

    int store_result = cupolas_vault_store(g_vault, cred_id, CUPOLAS_VAULT_CRED_PASSWORD, secret,
                                           strlen((const char *)secret), NULL);
    ASSERT(store_result == 0, "Store should succeed");

    /* 删除受 ACL 保护：先授予 test_agent DELETE 权限 */
    int grant_result = cupolas_vault_grant_access(g_vault, cred_id, "test_agent",
                                                  CUPOLAS_VAULT_OP_DELETE, 0);
    ASSERT(grant_result == 0, "Grant DELETE access should succeed");

    int delete_result = cupolas_vault_delete(g_vault, cred_id, "test_agent");
    ASSERT(delete_result == 0, "Delete should succeed");

    uint8_t buffer[256];
    size_t len = sizeof(buffer);
    int retrieve_result = cupolas_vault_retrieve(g_vault, cred_id, "test_agent", buffer, &len);
    ASSERT(retrieve_result != 0, "Retrieve after delete should fail");

    teardown_vault();
}

TEST(test_vault_exists)
{
    int result = setup_vault();
    ASSERT(result == 0, "Vault setup should succeed");

    const char *cred_id = "exists_test";
    const uint8_t *secret = (const uint8_t *)"exists_value";

    bool exists_before = cupolas_vault_exists(g_vault, cred_id);
    ASSERT(!exists_before, "Should not exist before store");

    cupolas_vault_store(g_vault, cred_id, CUPOLAS_VAULT_CRED_PASSWORD, secret,
                        strlen((const char *)secret), NULL);

    bool exists_after = cupolas_vault_exists(g_vault, cred_id);
    ASSERT(exists_after, "Should exist after store");

    teardown_vault();
}

TEST(test_vault_lock_unlock)
{
    int result = setup_vault();
    ASSERT(result == 0, "Vault setup should succeed");

    int lock_result = cupolas_vault_lock(g_vault);
    ASSERT(lock_result == 0, "Lock should succeed");
    ASSERT(cupolas_vault_is_locked(g_vault), "Should be locked");

    int unlock_result = cupolas_vault_unlock(g_vault, "test_password");
    ASSERT(unlock_result == 0, "Unlock should succeed");
    ASSERT(!cupolas_vault_is_locked(g_vault), "Should be unlocked");

    teardown_vault();
}

TEST(test_vault_list)
{
    int result = setup_vault();
    ASSERT(result == 0, "Vault setup should succeed");

    const uint8_t *secret = (const uint8_t *)"list_test_value";
    cupolas_vault_store(g_vault, "list_1", CUPOLAS_VAULT_CRED_PASSWORD, secret,
                        strlen((const char *)secret), NULL);
    cupolas_vault_store(g_vault, "list_2", CUPOLAS_VAULT_CRED_KEY, secret,
                        strlen((const char *)secret), NULL);

    cupolas_vault_metadata_t *metadata_array = NULL;
    size_t count = 0;
    int list_result = cupolas_vault_list(g_vault, 0, &metadata_array, &count);
    if (list_result == 0) {
        printf("Listed %zu vault entries", count);
        cupolas_vault_free_list(metadata_array, count);
    } else {
        printf("List entries skipped");
    }

    teardown_vault();
}

/* 导出容器 v3 布局（见 cupolas_vault_io.c 文件头）：
 *   header : magic(4) | version(4) | file_salt(32) | export_time(time_t) |
 *            agent_id_len(size_t) | agent_id | cred_count(4)
 *   entry  : id_len(size_t) | cred_id | type | plain_len(8) | cipher_len(8) |
 *            ciphertext | file_tag | iv | tag | salt | acl | metadata     */
#define VAULT_HDR_SALT_SIZE 32u

static size_t vault_test_first_cipher_offset(void)
{
    return sizeof(uint32_t) * 2 + VAULT_HDR_SALT_SIZE + sizeof(time_t) + sizeof(size_t) +
           strlen("test_agent") + sizeof(uint32_t) + sizeof(size_t) + strlen("export_test") +
           sizeof(cupolas_vault_cred_type_t) + sizeof(size_t) * 2;
}

static void vault_test_close(cupolas_vault_t *v)
{
    if (v)
        cupolas_vault_close(v);
}

TEST(test_vault_export_import)
{
    int result = setup_vault();
    ASSERT(result == 0, "Vault setup should succeed");

    const char *cred_id = "export_test";
    const uint8_t *secret = (const uint8_t *)"s3cr3t-value";
    size_t secret_len = strlen((const char *)secret);
    int store_result = cupolas_vault_store(g_vault, cred_id, CUPOLAS_VAULT_CRED_PASSWORD, secret,
                                           secret_len, NULL);
    ASSERT(store_result == 0, "Store for export should succeed");

    const char *path = AIRY_TMP_DIR "/cupolas_export.enc";
    remove(path);
    int export_result = cupolas_vault_export(g_vault, path, "export_pass", "test_agent");
    ASSERT(export_result == 0, "Export should succeed");

    /* 导入到独立的 vault 上下文：同名同口令派生同一 master key，导入的
     * 内存态密文才能被 retrieve 解密；也避开同 ID 追加路径。 */
    cupolas_vault_t *imported_vault = NULL;
    result = cupolas_vault_open("test_vault", "test_password", &imported_vault);
    ASSERT(result == 0, "Import vault open should succeed");
    ASSERT(imported_vault != NULL, "Import vault context should not be NULL");

    int import_result = cupolas_vault_import(imported_vault, path, "export_pass", "test_agent");
    ASSERT(import_result == 1, "Import should return exactly one entry");
    ASSERT(cupolas_vault_exists(imported_vault, cred_id), "Imported entry should exist");

    /* 导出未带 ACL：授予 READ 后 retrieve 必须还原出原明文——这是 v2
     * 缺 tag 时失败的路径（SET_TAG 用零 tag → 解密失败）。 */
    int grant_result = cupolas_vault_grant_access(imported_vault, cred_id, "test_agent",
                                                  CUPOLAS_VAULT_OP_READ, 0);
    ASSERT(grant_result == 0, "Grant READ on imported entry should succeed");

    uint8_t retrieved[64];
    size_t retrieved_len = sizeof(retrieved);
    int retrieve_result =
        cupolas_vault_retrieve(imported_vault, cred_id, "test_agent", retrieved, &retrieved_len);
    ASSERT(retrieve_result == 0, "Imported entry should decrypt with the vault master key");
    ASSERT(retrieved_len == secret_len, "Imported length should match");
    ASSERT(memcmp(retrieved, secret, secret_len) == 0, "Imported plaintext should match original");
    vault_test_close(imported_vault);

    /* 错误口令：PBKDF2 派生不同 key → GCM tag 失配 → 0 条，且不得入表 */
    cupolas_vault_t *wrong_pw_vault = NULL;
    result = cupolas_vault_open("test_vault", "test_password", &wrong_pw_vault);
    ASSERT(result == 0, "Wrong-password vault open should succeed");
    import_result = cupolas_vault_import(wrong_pw_vault, path, "wrong_pass", "test_agent");
    ASSERT(import_result == 0, "Wrong password must import zero entries");
    ASSERT(!cupolas_vault_exists(wrong_pw_vault, cred_id), "Wrong password must not install an entry");
    vault_test_close(wrong_pw_vault);

    /* 读回容器，构造「篡改首条密文」与「v2 头」两个变体 */
    FILE *f = fopen(path, "rb");
    ASSERT(f != NULL, "Exported container should be readable");
    uint8_t buf[4096];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    ASSERT(n > 0 && n < sizeof(buf), "Exported container should fit the read buffer");

    size_t cipher_off = vault_test_first_cipher_offset();
    ASSERT(cipher_off < n, "Computed ciphertext offset should be inside the container");
    buf[cipher_off] ^= 0xFF;

    const char *tampered_path = AIRY_TMP_DIR "/cupolas_export_tampered.enc";
    f = fopen(tampered_path, "wb");
    ASSERT(f != NULL, "Tampered container should be writable");
    ASSERT(fwrite(buf, 1, n, f) == n, "Tampered container write should complete");
    fclose(f);

    cupolas_vault_t *tampered_vault = NULL;
    result = cupolas_vault_open("test_vault", "test_password", &tampered_vault);
    ASSERT(result == 0, "Tampered-container vault open should succeed");
    import_result = cupolas_vault_import(tampered_vault, tampered_path, "export_pass", "test_agent");
    ASSERT(import_result == 0, "Tampered ciphertext must import zero entries");
    ASSERT(!cupolas_vault_exists(tampered_vault, cred_id), "Tampered container must not install an entry");
    vault_test_close(tampered_vault);

    /* v2 头：显式 NOT_SUPPORTED，而不是静默 0 条 */
    uint32_t v2_version = 2;
    memcpy(buf + sizeof(uint32_t), &v2_version, sizeof(v2_version));
    const char *v2_path = AIRY_TMP_DIR "/cupolas_export_v2.enc";
    f = fopen(v2_path, "wb");
    ASSERT(f != NULL, "v2 container should be writable");
    ASSERT(fwrite(buf, 1, n, f) == n, "v2 container write should complete");
    fclose(f);

    cupolas_vault_t *v2_vault = NULL;
    result = cupolas_vault_open("test_vault", "test_password", &v2_vault);
    ASSERT(result == 0, "v2-container vault open should succeed");
    import_result = cupolas_vault_import(v2_vault, v2_path, "export_pass", "test_agent");
    ASSERT(import_result == cupolas_ERR_NOT_SUPPORTED, "v2 container must be rejected with NOT_SUPPORTED");
    ASSERT(!cupolas_vault_exists(v2_vault, cred_id), "v2 container must not install an entry");
    vault_test_close(v2_vault);

    remove(path);
    remove(tampered_path);
    remove(v2_path);

    teardown_vault();
}

TEST(test_vault_grant_revoke_access)
{
    int result = setup_vault();
    ASSERT(result == 0, "Vault setup should succeed");

    const uint8_t *secret = (const uint8_t *)"acl_test_value";
    cupolas_vault_store(g_vault, "acl_test", CUPOLAS_VAULT_CRED_PASSWORD, secret,
                        strlen((const char *)secret), NULL);

    int grant_result =
        cupolas_vault_grant_access(g_vault, "acl_test", "agent_001", CUPOLAS_VAULT_OP_READ, 0);
    if (grant_result == 0) {
        bool has_access =
            cupolas_vault_check_access(g_vault, "acl_test", "agent_001", CUPOLAS_VAULT_OP_READ);
        ASSERT(has_access, "Agent should have read access");

        int revoke_result = cupolas_vault_revoke_access(g_vault, "acl_test", "agent_001");
        ASSERT(revoke_result == 0, "Revoke should succeed");
    }

    teardown_vault();
}

static void run_all_tests(void)
{
    printf("\n=== Cupolas Vault Module Tests ===\n\n");

    RUN_TEST(test_vault_init_cleanup);
    RUN_TEST(test_vault_open_close);
    RUN_TEST(test_vault_store_and_retrieve);
    RUN_TEST(test_vault_store_duplicate_id);
    RUN_TEST(test_vault_retrieve_nonexistent);
    RUN_TEST(test_vault_delete);
    RUN_TEST(test_vault_exists);
    RUN_TEST(test_vault_lock_unlock);
    RUN_TEST(test_vault_list);
    RUN_TEST(test_vault_export_import);
    RUN_TEST(test_vault_grant_revoke_access);

    printf("\n=== Test Summary ===\n");
    printf("Total:  %d\n", tests_run);
    printf("Passed: %d\n", tests_passed);
    printf("Failed: %d\n", tests_failed);
}

int main(void)
{
    run_all_tests();
    return tests_failed > 0 ? 1 : 0;
}
