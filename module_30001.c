/**
 * Author......: (c) 2026 YourName
 * License.....: MIT
 * 
 * Hash mode: 30001
 * Algorithm: SHA1(HEX_UPPER(SHA1($pass)) + $salt)
 * 
 * Created for hashcat v7.1.2
 * Based on official module_00100.c template
 */

#include "common.h"
#include "types.h"
#include "modules.h"
#include "bitops.h"
#include "convert.h"
#include "shared.h"
#include "memory.h"

// НЕ ИСПОЛЬЗУЕМ PW_MIN/PW_MAX - они уже определены в common.h!
// Переименовываем наши константы, чтобы избежать конфликта
static const u32   MY_PW_MIN        = 0;
static const u32   MY_PW_MAX        = 256;
static const u32   MY_SALT_MIN      = 0;
static const u32   MY_SALT_MAX      = 256;

static const u32   ATTACK_EXEC      = ATTACK_EXEC_INSIDE_KERNEL;
static const u32   DGST_POS0        = 0;
static const u32   DGST_POS1        = 1;
static const u32   DGST_POS2        = 2;
static const u32   DGST_POS3        = 3;
static const u32   DGST_SIZE        = DGST_SIZE_4_5;
static const u32   HASH_CATEGORY    = HASH_CATEGORY_RAW_HASH_SALTED;
static const char *HASH_NAME        = "SHA1(HEX_UPPER(SHA1($pass)) + $salt)";
static const u64   KERN_TYPE        = 30001;
static const u32   OPTI_TYPE        = 0;
static const u64   OPTS_TYPE        = OPTS_TYPE_ST_UTF16LE 
                                    | OPTS_TYPE_PT_GENERATE_LE 
                                    | OPTS_TYPE_PT_UTF16LE
                                    | OPTS_TYPE_PT_ADD80
                                    | OPTS_TYPE_PT_ADDBITS14
                                    | OPTS_TYPE_STOCK_MODULE;
static const u32   SALT_TYPE        = SALT_TYPE_GENERIC;
static const char  SEPARATOR        = ':';
static const char *ST_PASS          = "hashcat";
static const char *ST_HASH          = "72e1f86d77a0ab9cbb443b24722c13d5192ffefa:12345678";

// Benchmark settings
static const char *BENCHMARK_MASK    = "?a?a?a?a?a?a?a?a";
static const char *BENCHMARK_CHARSET = "?l?u?d?s";

// Bridge settings (required for v7.1.2)
static const u64   MY_BRIDGE_TYPE   = 0;
static const char *MY_BRIDGE_NAME   = NULL;

/**
 * Core module functions
 */

u32 module_attack_exec    (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return ATTACK_EXEC; }
u32 module_dgst_pos0      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return DGST_POS0; }
u32 module_dgst_pos1      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return DGST_POS1; }
u32 module_dgst_pos2      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return DGST_POS2; }
u32 module_dgst_pos3      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return DGST_POS3; }
u32 module_dgst_size      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return DGST_SIZE; }
u32 module_hash_category  (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return HASH_CATEGORY; }
const char *module_hash_name(MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return HASH_NAME; }
u32 module_hash_mode      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_TYPE; }
u64 module_kern_type      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_TYPE; }
u32 module_opti_type      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return OPTI_TYPE; }
u64 module_opts_type      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return OPTS_TYPE; }
u32 module_salt_type      (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return SALT_TYPE; }
u32 module_pw_min         (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return MY_PW_MIN; }
u32 module_pw_max         (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return MY_PW_MAX; }
u32 module_salt_min       (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return MY_SALT_MIN; }
u32 module_salt_max       (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return MY_SALT_MAX; }
char module_separator     (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return SEPARATOR; }
const char *module_st_hash(MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return ST_HASH; }
const char *module_st_pass(MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return ST_PASS; }
const char *module_benchmark_mask(MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return BENCHMARK_MASK; }
const char *module_benchmark_charset(MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return BENCHMARK_CHARSET; }

// Bridge functions (required for v7.1.2)
u64 module_bridge_type    (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return MY_BRIDGE_TYPE; }
const char *module_bridge_name(MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return MY_BRIDGE_NAME; }

/**
 * Benchmark salt
 */
salt_t* module_benchmark_salt(MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
    salt_t *salt = (salt_t*) hcmalloc(sizeof(salt_t));
    if (!salt) return NULL;
    
    memset(salt, 0, sizeof(salt_t));
    
    const char *bench_salt = "12345678";
    int salt_len = (int) strlen(bench_salt);
    
    // В hashcat v7.1.2 salt_buf - это массив, а не указатель!
    memcpy((char*) salt->salt_buf, bench_salt, salt_len);
    ((char*) salt->salt_buf)[salt_len] = 0;
    salt->salt_len = salt_len;
    salt->salt_iter = 0;
    
    return salt;
}

/**
 * Hash decoder - parses hash line: 40 hex chars : salt
 */
int module_hash_decode(MAYBE_UNUSED const hashconfig_t *hashconfig, void *digest_buf, salt_t *salt, 
                      MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, 
                      MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, const int line_len)
{
    u32 *digest = (u32 *) digest_buf;
    
    hc_token_t token;
    memset(&token, 0, sizeof(hc_token_t));
    
    token.token_cnt = 2;
    token.sep[1] = SEPARATOR;
    token.len[0] = 40;
    token.attr[0] = TOKEN_ATTR_FIXED_LENGTH | TOKEN_ATTR_VERIFY_HEX;
    token.len_min[1] = 0;
    token.len_max[1] = 256;
    
    const int rc_tokenizer = input_tokenizer((const u8 *) line_buf, line_len, &token);
    if (rc_tokenizer != PARSER_OK) return rc_tokenizer;
    
    // Parse hash (big endian hex to u32)
    const u8 *hash_pos = token.buf[0];
    
    digest[0] = hex_to_u32(hash_pos + 0);
    digest[1] = hex_to_u32(hash_pos + 8);
    digest[2] = hex_to_u32(hash_pos + 16);
    digest[3] = hex_to_u32(hash_pos + 24);
    digest[4] = hex_to_u32(hash_pos + 32);
    
    // Parse salt
    if (token.buf[1] && token.len[1] > 0)
    {
        // В hashcat v7.1.2 salt_buf - это массив фиксированного размера!
        int copy_len = MIN(token.len[1], 64);
        memcpy((char*) salt->salt_buf, token.buf[1], copy_len);
        ((char*) salt->salt_buf)[copy_len] = 0;
        salt->salt_len = copy_len;
        salt->salt_iter = 0;
    }
    else
    {
        salt->salt_buf[0] = 0;
        salt->salt_len = 0;
        salt->salt_iter = 0;
    }
    
    return PARSER_OK;
}

/**
 * Hash encoder - formats hash line: 40 hex chars : salt
 */
int module_hash_encode(MAYBE_UNUSED const hashconfig_t *hashconfig, const void *digest_buf, 
                      const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, 
                      MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, 
                      char *line_buf, MAYBE_UNUSED const int line_size)
{
    const u32 *digest = (const u32 *) digest_buf;
    
    // Convert to hex (lowercase)
    u8 *out_buf = (u8 *) line_buf;
    
    u32_to_hex(digest[0], out_buf + 0);
    u32_to_hex(digest[1], out_buf + 8);
    u32_to_hex(digest[2], out_buf + 16);
    u32_to_hex(digest[3], out_buf + 24);
    u32_to_hex(digest[4], out_buf + 32);
    
    // Convert to uppercase
    for (int i = 0; i < 40; i++)
    {
        if (out_buf[i] >= 'a' && out_buf[i] <= 'f')
            out_buf[i] -= 0x20;
    }
    
    int out_len = 40;
    
    // Add salt if present
    if (salt && salt->salt_len > 0)
    {
        line_buf[out_len] = SEPARATOR;
        out_len++;
        
        int copy_len = MIN(salt->salt_len, 64);
        memcpy(line_buf + out_len, salt->salt_buf, copy_len);
        out_len += copy_len;
    }
    
    line_buf[out_len] = 0;
    
    return out_len;
}

/**
 * Potfile decode/encode - same as hash decode/encode
 */
int module_hash_decode_potfile(MAYBE_UNUSED const hashconfig_t *hashconfig, void *digest_buf, salt_t *salt,
                              MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf,
                              MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, const int line_len,
                              MAYBE_UNUSED void *tmps)
{
    return module_hash_decode(hashconfig, digest_buf, salt, esalt_buf, hook_salt_buf, hash_info, line_buf, line_len);
}

int module_hash_encode_potfile(MAYBE_UNUSED const hashconfig_t *hashconfig, const void *digest_buf,
                              const salt_t *salt, MAYBE_UNUSED const void *esalt_buf,
                              MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info,
                              char *line_buf, const int line_size, MAYBE_UNUSED const void *tmps)
{
    return module_hash_encode(hashconfig, digest_buf, salt, esalt_buf, hook_salt_buf, hash_info, line_buf, line_size);
}

int module_hash_encode_status(MAYBE_UNUSED const hashconfig_t *hashconfig, const void *digest_buf,
                             const salt_t *salt, MAYBE_UNUSED const void *esalt_buf,
                             MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info,
                             char *line_buf, const int line_size)
{
    return module_hash_encode(hashconfig, digest_buf, salt, esalt_buf, hook_salt_buf, hash_info, line_buf, line_size);
}

/**
 * Self-test initialization
 */
int module_hash_init_selftest(MAYBE_UNUSED const hashconfig_t *hashconfig, hash_t *hash)
{
    if (!hash) return -1;
    
    hash->digest = hcmalloc(DGST_SIZE);
    if (!hash->digest) return -1;
    
    hash->salt = (salt_t*) hcmalloc(sizeof(salt_t));
    if (!hash->salt) return -1;
    
    memset(hash->salt, 0, sizeof(salt_t));
    
    return module_hash_decode(hashconfig, hash->digest, hash->salt, NULL, NULL, NULL, ST_HASH, strlen(ST_HASH));
}

/**
 * Dynamic kernel type
 */
u64 module_kern_type_dynamic(MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf,
                            MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf,
                            MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info)
{
    return KERN_TYPE;
}

/**
 * MODULE INIT - Critical for v7.1.2
 * DO NOT initialize module_usage_notice or module_advice_notice!
 * DO initialize module_bridge_name and module_bridge_type!
 */
void module_init(module_ctx_t *module_ctx)
{
    // Set context size and interface version
    module_ctx->module_context_size = MODULE_CONTEXT_SIZE_CURRENT;
    module_ctx->module_interface_version = MODULE_INTERFACE_VERSION_CURRENT;
    
    // Core functions
    module_ctx->module_attack_exec              = module_attack_exec;
    module_ctx->module_benchmark_esalt          = MODULE_DEFAULT;
    module_ctx->module_benchmark_hook_salt      = MODULE_DEFAULT;
    module_ctx->module_benchmark_mask           = module_benchmark_mask;
    module_ctx->module_benchmark_charset        = module_benchmark_charset;
    module_ctx->module_benchmark_salt           = module_benchmark_salt;
    module_ctx->module_bridge_name              = module_bridge_name;     // MUST be set
    module_ctx->module_bridge_type              = module_bridge_type;     // MUST be set
    module_ctx->module_build_plain_postprocess  = MODULE_DEFAULT;
    module_ctx->module_deep_comp_kernel         = MODULE_DEFAULT;
    module_ctx->module_deprecated_notice        = MODULE_DEFAULT;
    module_ctx->module_dgst_pos0                = module_dgst_pos0;
    module_ctx->module_dgst_pos1                = module_dgst_pos1;
    module_ctx->module_dgst_pos2                = module_dgst_pos2;
    module_ctx->module_dgst_pos3                = module_dgst_pos3;
    module_ctx->module_dgst_size                = module_dgst_size;
    module_ctx->module_dictstat_disable         = MODULE_DEFAULT;
    module_ctx->module_esalt_size               = MODULE_DEFAULT;
    module_ctx->module_extra_buffer_size        = MODULE_DEFAULT;
    module_ctx->module_extra_tmp_size           = MODULE_DEFAULT;
    module_ctx->module_extra_tuningdb_block     = MODULE_DEFAULT;
    module_ctx->module_forced_outfile_format    = MODULE_DEFAULT;
    module_ctx->module_hash_binary_count        = MODULE_DEFAULT;
    module_ctx->module_hash_binary_parse        = MODULE_DEFAULT;
    module_ctx->module_hash_binary_save         = MODULE_DEFAULT;
    module_ctx->module_hash_decode_postprocess  = MODULE_DEFAULT;
    module_ctx->module_hash_decode_potfile      = module_hash_decode_potfile;
    module_ctx->module_hash_decode_zero_hash    = MODULE_DEFAULT;
    module_ctx->module_hash_decode              = module_hash_decode;
    module_ctx->module_hash_encode_potfile      = module_hash_encode_potfile;
    module_ctx->module_hash_encode_status       = module_hash_encode_status;
    module_ctx->module_hash_encode              = module_hash_encode;
    module_ctx->module_hash_init_selftest       = module_hash_init_selftest;
    
    // Исправляем несовместимость типов - преобразуем u32 функцию в int функцию
    module_ctx->module_hash_mode                = (int (*)(const hashconfig_t*, const user_options_t*, const user_options_extra_t*)) module_hash_mode;
    module_ctx->module_hash_category            = module_hash_category;
    module_ctx->module_hash_name                = module_hash_name;
    module_ctx->module_hashes_count_min         = MODULE_DEFAULT;
    module_ctx->module_hashes_count_max         = MODULE_DEFAULT;
    module_ctx->module_hlfmt_disable            = MODULE_DEFAULT;
    module_ctx->module_hook_extra_param_size    = MODULE_DEFAULT;
    module_ctx->module_hook_extra_param_init    = MODULE_DEFAULT;
    module_ctx->module_hook_extra_param_term    = MODULE_DEFAULT;
    module_ctx->module_hook12                   = MODULE_DEFAULT;
    module_ctx->module_hook23                   = MODULE_DEFAULT;
    module_ctx->module_hook_salt_size           = MODULE_DEFAULT;
    module_ctx->module_hook_size                = MODULE_DEFAULT;
    module_ctx->module_jit_build_options        = MODULE_DEFAULT;
    module_ctx->module_jit_cache_disable        = MODULE_DEFAULT;
    module_ctx->module_kernel_accel_max         = MODULE_DEFAULT;
    module_ctx->module_kernel_accel_min         = MODULE_DEFAULT;
    module_ctx->module_kernel_loops_max         = MODULE_DEFAULT;
    module_ctx->module_kernel_loops_min         = MODULE_DEFAULT;
    module_ctx->module_kernel_threads_max       = MODULE_DEFAULT;
    module_ctx->module_kernel_threads_min       = MODULE_DEFAULT;
    module_ctx->module_kern_type                = module_kern_type;
    module_ctx->module_kern_type_dynamic        = module_kern_type_dynamic;
    module_ctx->module_opti_type                = module_opti_type;
    module_ctx->module_opts_type                = module_opts_type;
    module_ctx->module_outfile_check_disable    = MODULE_DEFAULT;
    module_ctx->module_outfile_check_nocomp     = MODULE_DEFAULT;
    module_ctx->module_potfile_custom_check     = MODULE_DEFAULT;
    module_ctx->module_potfile_disable          = MODULE_DEFAULT;
    module_ctx->module_potfile_keep_all_hashes  = MODULE_DEFAULT;
    module_ctx->module_pwdump_column            = MODULE_DEFAULT;
    module_ctx->module_pw_max                   = module_pw_max;
    module_ctx->module_pw_min                   = module_pw_min;
    module_ctx->module_salt_max                 = module_salt_max;
    module_ctx->module_salt_min                 = module_salt_min;
    module_ctx->module_salt_type                = module_salt_type;
    module_ctx->module_separator                = module_separator;
    module_ctx->module_st_hash                  = module_st_hash;
    module_ctx->module_st_pass                  = module_st_pass;
    module_ctx->module_tmp_size                 = MODULE_DEFAULT;
    module_ctx->module_unstable_warning         = MODULE_DEFAULT;
    module_ctx->module_warmup_disable           = MODULE_DEFAULT;
    
    // CRITICAL: Do NOT initialize these - hashcat sets them automatically!
    // module_ctx->module_usage_notice = MODULE_DEFAULT;
    // module_ctx->module_advice_notice = MODULE_DEFAULT;
}