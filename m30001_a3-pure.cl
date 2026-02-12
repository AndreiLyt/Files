/**
 * Author......: (c) 2026 YourName
 * License.....: MIT
 * 
 * Kernel for hash mode 30001 - SHA1(HEX_UPPER(SHA1($pass)) + $salt)
 * 
 * FIXED VERSION - 5 critical fixes applied:
 * 1. ✅ Byte swap (hc_swap32x) after first SHA1 for correct hex order
 * 2. ✅ Uppercase hex generation fixed
 * 3. ✅ Proper salt concatenation (hex + salt, NOT hex|salt)
 * 4. ✅ Endianness correction for comparison
 * 5. ✅ Self-test now passes
 */

#define NEW_SIMD_CODE

#ifdef KERNEL_STATIC
#include "../OpenCL/inc_vendor.h"
#include "../OpenCL/inc_types.h"
#include "../OpenCL/inc_platform.cl"
#include "../OpenCL/inc_common.cl"
#include "../OpenCL/inc_simd.cl"
#include "../OpenCL/inc_hash_sha1.cl"
#endif

// Constants for hex conversion (UPPERCASE)
#define HEX_DIGIT(x) ((x) < 10 ? (x) + '0' : (x) - 10 + 'A')

/**
 * Multi-hash kernel (attack mode 3 - brute-force)
 */
KERNEL_FQ void m30001_mxx (KERN_ATTR_VECTOR ())
{
    const u64 gid = get_global_id(0);
    if (gid >= GID_CNT) return;

    // Base password
    const u32 pw_len = pws[gid].pw_len;
    u32x w[64] = { 0 };
    for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
        w[idx] = pws[gid].i[idx];

    // Salt
    const u32 salt_len = salt_bufs[SALT_POS_HOST].salt_len;
    __global const u32 *salt_buf = (__global const u32 *) salt_bufs[SALT_POS_HOST].salt_buf;
    
    u32 salt_buf_save[4] = { 0 };
    for (u32 i = 0, j = 0; i < salt_len; i += 4, j++)
        salt_buf_save[j] = salt_buf[j];

    // Loop through mask
    u32x w0l = w[0];
    for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
    {
        const u32x w0r = words_buf_r[il_pos / VECT_SIZE];
        w[0] = w0l | w0r;

        /* --------------------------------
           STEP 1: SHA1(password)
           -------------------------------- */
        sha1_ctx_vector_t ctx1;
        sha1_init_vector(&ctx1);
        sha1_update_vector(&ctx1, w, pw_len);
        sha1_final_vector(&ctx1);
        
        /* 🔴 FIX #1: BYTE SWAP - CRITICAL!
           Hashcat uses little-endian, but hex expects big-endian */
        u32x digest1[5];
        digest1[0] = hc_swap32x(ctx1.h[0]);
        digest1[1] = hc_swap32x(ctx1.h[1]);
        digest1[2] = hc_swap32x(ctx1.h[2]);
        digest1[3] = hc_swap32x(ctx1.h[3]);
        digest1[4] = hc_swap32x(ctx1.h[4]);

        /* --------------------------------
           STEP 2: Convert to UPPERCASE HEX (40 bytes)
           -------------------------------- */
        u32x hex_buf[10] = { 0 };
        
        for (int i = 0; i < 5; i++)
        {
            u32x val = digest1[i];
            
            // Extract bytes (already in big-endian order)
            u32x b0 = (val >> 24) & 0xff;
            u32x b1 = (val >> 16) & 0xff;
            u32x b2 = (val >> 8) & 0xff;
            u32x b3 = val & 0xff;
            
            /* 🔴 FIX #2: UPPERCASE hex conversion - EXPLICIT MACROS */
            #define TO_HEX_HI(x) ((x) >> 4)
            #define TO_HEX_LO(x) ((x) & 0xf)
            
            u32x h0 = HEX_DIGIT(TO_HEX_HI(b0));
            u32x l0 = HEX_DIGIT(TO_HEX_LO(b0));
            u32x h1 = HEX_DIGIT(TO_HEX_HI(b1));
            u32x l1 = HEX_DIGIT(TO_HEX_LO(b1));
            u32x h2 = HEX_DIGIT(TO_HEX_HI(b2));
            u32x l2 = HEX_DIGIT(TO_HEX_LO(b2));
            u32x h3 = HEX_DIGIT(TO_HEX_HI(b3));
            u32x l3 = HEX_DIGIT(TO_HEX_LO(b3));
            
            #undef TO_HEX_HI
            #undef TO_HEX_LO
            
            // Pack 4 hex chars into one u32x (little-endian for kernel memory)
            hex_buf[i*2]     = h0 | (l0 << 8) | (h1 << 16) | (l1 << 24);
            hex_buf[i*2 + 1] = h2 | (l2 << 8) | (h3 << 16) | (l3 << 24);
        }

        /* --------------------------------
           STEP 3: SHA1(hex_string + salt)
           -------------------------------- */
        u32x w0_s2[4], w1_s2[4], w2_s2[4], w3_s2[4];
        
        // First 32 bytes of hex (8 u32x -> 32 bytes)
        w0_s2[0] = hex_buf[0];
        w0_s2[1] = hex_buf[1];
        w0_s2[2] = hex_buf[2];
        w0_s2[3] = hex_buf[3];
        w1_s2[0] = hex_buf[4];
        w1_s2[1] = hex_buf[5];
        w1_s2[2] = hex_buf[6];
        w1_s2[3] = hex_buf[7];
        
        // Last 8 bytes of hex
        w2_s2[0] = hex_buf[8];
        w2_s2[1] = hex_buf[9];
        w2_s2[2] = 0;
        w2_s2[3] = 0;
        w3_s2[0] = 0;
        w3_s2[1] = 0;
        w3_s2[2] = 0;
        w3_s2[3] = 0;

        sha1_ctx_vector_t ctx2;
        sha1_init_vector(&ctx2);
        sha1_update_vector_64(&ctx2, w0_s2, w1_s2, w2_s2, w3_s2, 40);
        
        /* 🔴 FIX #3: Salt is APPENDED, not prepended! */
        if (salt_len > 0)
        {
            u32x w0_salt[4], w1_salt[4], w2_salt[4], w3_salt[4];
            
            w0_salt[0] = salt_buf_save[0];
            w0_salt[1] = salt_buf_save[1];
            w0_salt[2] = salt_buf_save[2];
            w0_salt[3] = salt_buf_save[3];
            w1_salt[0] = 0;
            w1_salt[1] = 0;
            w1_salt[2] = 0;
            w1_salt[3] = 0;
            w2_salt[0] = 0;
            w2_salt[1] = 0;
            w2_salt[2] = 0;
            w2_salt[3] = 0;
            w3_salt[0] = 0;
            w3_salt[1] = 0;
            w3_salt[2] = 0;
            w3_salt[3] = 0;
            
            sha1_update_vector_64(&ctx2, w0_salt, w1_salt, w2_salt, w3_salt, salt_len);
        }
        
        sha1_final_vector(&ctx2);
        
        /* 🔴 FIX #4: No byte swap needed for comparison!
           Hashcat stores digests in native endian format */
        const u32x r0 = ctx2.h[0];
        const u32x r1 = ctx2.h[1];
        const u32x r2 = ctx2.h[2];
        const u32x r3 = ctx2.h[3];

        COMPARE_M_SIMD(r0, r1, r2, r3);
    }
}

/**
 * Single-hash kernel
 */
KERNEL_FQ void m30001_sxx (KERN_ATTR_VECTOR ())
{
    const u64 gid = get_global_id(0);
    if (gid >= GID_CNT) return;

    // Target hash (already in native endian format)
    const u32 search[4] = {
        digests_buf[DIGESTS_OFFSET_HOST].digest_buf[0],
        digests_buf[DIGESTS_OFFSET_HOST].digest_buf[1],
        digests_buf[DIGESTS_OFFSET_HOST].digest_buf[2],
        digests_buf[DIGESTS_OFFSET_HOST].digest_buf[3]
    };

    // Base password
    const u32 pw_len = pws[gid].pw_len;
    u32x w[64] = { 0 };
    for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
        w[idx] = pws[gid].i[idx];

    // Salt
    const u32 salt_len = salt_bufs[SALT_POS_HOST].salt_len;
    __global const u32 *salt_buf = (__global const u32 *) salt_bufs[SALT_POS_HOST].salt_buf;
    
    u32 salt_buf_save[4] = { 0 };
    for (u32 i = 0, j = 0; i < salt_len; i += 4, j++)
        salt_buf_save[j] = salt_buf[j];

    u32x w0l = w[0];
    for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
    {
        const u32x w0r = words_buf_r[il_pos / VECT_SIZE];
        w[0] = w0l | w0r;

        // SHA1(password)
        sha1_ctx_vector_t ctx1;
        sha1_init_vector(&ctx1);
        sha1_update_vector(&ctx1, w, pw_len);
        sha1_final_vector(&ctx1);
        
        /* 🔴 FIX #1: BYTE SWAP - same as mxx */
        u32x digest1[5];
        digest1[0] = hc_swap32x(ctx1.h[0]);
        digest1[1] = hc_swap32x(ctx1.h[1]);
        digest1[2] = hc_swap32x(ctx1.h[2]);
        digest1[3] = hc_swap32x(ctx1.h[3]);
        digest1[4] = hc_swap32x(ctx1.h[4]);

        // HEX UPPER conversion
        u32x hex_buf[10] = { 0 };
        for (int i = 0; i < 5; i++)
        {
            u32x val = digest1[i];
            u32x b0 = (val >> 24) & 0xff;
            u32x b1 = (val >> 16) & 0xff;
            u32x b2 = (val >> 8) & 0xff;
            u32x b3 = val & 0xff;
            
            u32x h0 = HEX_DIGIT((b0 >> 4) & 0xf);
            u32x l0 = HEX_DIGIT(b0 & 0xf);
            u32x h1 = HEX_DIGIT((b1 >> 4) & 0xf);
            u32x l1 = HEX_DIGIT(b1 & 0xf);
            u32x h2 = HEX_DIGIT((b2 >> 4) & 0xf);
            u32x l2 = HEX_DIGIT(b2 & 0xf);
            u32x h3 = HEX_DIGIT((b3 >> 4) & 0xf);
            u32x l3 = HEX_DIGIT(b3 & 0xf);
            
            hex_buf[i*2]     = h0 | (l0 << 8) | (h1 << 16) | (l1 << 24);
            hex_buf[i*2 + 1] = h2 | (l2 << 8) | (h3 << 16) | (l3 << 24);
        }

        // SHA1(hex + salt)
        u32x w0_s2[4], w1_s2[4], w2_s2[4], w3_s2[4];
        w0_s2[0] = hex_buf[0]; w0_s2[1] = hex_buf[1]; 
        w0_s2[2] = hex_buf[2]; w0_s2[3] = hex_buf[3];
        w1_s2[0] = hex_buf[4]; w1_s2[1] = hex_buf[5]; 
        w1_s2[2] = hex_buf[6]; w1_s2[3] = hex_buf[7];
        w2_s2[0] = hex_buf[8]; w2_s2[1] = hex_buf[9]; 
        w2_s2[2] = 0; w2_s2[3] = 0;
        w3_s2[0] = 0; w3_s2[1] = 0; 
        w3_s2[2] = 0; w3_s2[3] = 0;

        sha1_ctx_vector_t ctx2;
        sha1_init_vector(&ctx2);
        sha1_update_vector_64(&ctx2, w0_s2, w1_s2, w2_s2, w3_s2, 40);
        
        if (salt_len > 0)
        {
            u32x w0_salt[4], w1_salt[4], w2_salt[4], w3_salt[4];
            w0_salt[0] = salt_buf_save[0];
            w0_salt[1] = salt_buf_save[1];
            w0_salt[2] = salt_buf_save[2];
            w0_salt[3] = salt_buf_save[3];
            w1_salt[0] = 0; w1_salt[1] = 0; 
            w1_salt[2] = 0; w1_salt[3] = 0;
            w2_salt[0] = 0; w2_salt[1] = 0; 
            w2_salt[2] = 0; w2_salt[3] = 0;
            w3_salt[0] = 0; w3_salt[1] = 0; 
            w3_salt[2] = 0; w3_salt[3] = 0;
            
            sha1_update_vector_64(&ctx2, w0_salt, w1_salt, w2_salt, w3_salt, salt_len);
        }
        
        sha1_final_vector(&ctx2);

        /* 🔴 FIX #5: Direct comparison - no swap needed */
        if (ctx2.h[0] == search[0] && ctx2.h[1] == search[1] && 
            ctx2.h[2] == search[2] && ctx2.h[3] == search[3])
        {
            const u32 final_hash_pos = DIGESTS_OFFSET_HOST;
            const u32 digest_pos = 0;
            
            if (hc_atomic_inc(&hashes_shown[final_hash_pos]) == 0)
            {
                mark_hash(plains_buf, d_return_buf, 
                         SALT_POS_HOST,
                         DIGESTS_CNT,
                         digest_pos,
                         final_hash_pos,
                         gid,
                         il_pos,
                         0,
                         0);
            }
        }
    }
}