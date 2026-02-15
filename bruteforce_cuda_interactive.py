import pycuda.driver as cuda
import pycuda.autoinit
from pycuda.compiler import SourceModule
import numpy as np
import re

# ----------------------------------------------------------------------
# CUDA-кернел (без изменений, он уже правильный)
# ----------------------------------------------------------------------
kernel_code = """
#define DEBUG 0   // 0 - отладка выключена, 1 - включена

typedef unsigned char  u8;
typedef unsigned int   u32;
typedef unsigned long long u64;

__device__ u32 rotl32(u32 x, int n) {
    return (x << n) | (x >> (32 - n));
}

// ------------------------------------------------------------------
// SHA1 core functions
// ------------------------------------------------------------------
__device__ void sha1_transform(u32 state[5], const u8 block[64]) {
    u32 w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((u32)block[i*4+0] << 24) |
               ((u32)block[i*4+1] << 16) |
               ((u32)block[i*4+2] << 8)  |
               ((u32)block[i*4+3]);
    }
    for (int i = 16; i < 80; i++) {
        w[i] = rotl32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    }

    u32 a = state[0];
    u32 b = state[1];
    u32 c = state[2];
    u32 d = state[3];
    u32 e = state[4];

    #define F0(x,y,z) ((z) ^ ((x) & ((y) ^ (z))))
    #define F1(x,y,z) ((x) ^ (y) ^ (z))
    #define F2(x,y,z) (((x) & (y)) | ((z) & ((x) ^ (y))))

    for (int i = 0; i < 20; i++) {
        u32 temp = rotl32(a,5) + F0(b,c,d) + e + w[i] + 0x5A827999;
        e = d;
        d = c;
        c = rotl32(b,30);
        b = a;
        a = temp;
    }
    for (int i = 20; i < 40; i++) {
        u32 temp = rotl32(a,5) + F1(b,c,d) + e + w[i] + 0x6ED9EBA1;
        e = d;
        d = c;
        c = rotl32(b,30);
        b = a;
        a = temp;
    }
    for (int i = 40; i < 60; i++) {
        u32 temp = rotl32(a,5) + F2(b,c,d) + e + w[i] + 0x8F1BBCDC;
        e = d;
        d = c;
        c = rotl32(b,30);
        b = a;
        a = temp;
    }
    for (int i = 60; i < 80; i++) {
        u32 temp = rotl32(a,5) + F1(b,c,d) + e + w[i] + 0xCA62C1D6;
        e = d;
        d = c;
        c = rotl32(b,30);
        b = a;
        a = temp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

// ------------------------------------------------------------------
// SHA1 context
// ------------------------------------------------------------------
struct sha1_ctx {
    u32 h[5];
    u64 count;       // количество обработанных байт
    u8 buffer[64];   // буфер для неполного блока
};

__device__ void sha1_init(sha1_ctx *ctx) {
    ctx->h[0] = 0x67452301;
    ctx->h[1] = 0xEFCDAB89;
    ctx->h[2] = 0x98BADCFE;
    ctx->h[3] = 0x10325476;
    ctx->h[4] = 0xC3D2E1F0;
    ctx->count = 0;
}

__device__ void sha1_update(sha1_ctx *ctx, const u8 *data, u32 len) {
    u32 buffer_index = ctx->count % 64;
    ctx->count += len;

    // Если есть остаток в буфере, сначала заполняем его
    if (buffer_index) {
        u32 space = 64 - buffer_index;
        if (len < space) {
            for (u32 i = 0; i < len; i++)
                ctx->buffer[buffer_index + i] = data[i];
            return;
        }
        for (u32 i = 0; i < space; i++)
            ctx->buffer[buffer_index + i] = data[i];
        sha1_transform(ctx->h, ctx->buffer);
        data += space;
        len -= space;
    }

    // Обрабатываем полные блоки
    while (len >= 64) {
        sha1_transform(ctx->h, data);
        data += 64;
        len -= 64;
    }

    // Сохраняем остаток в буфер
    for (u32 i = 0; i < len; i++)
        ctx->buffer[i] = data[i];
}

__device__ void sha1_final(sha1_ctx *ctx, u32 output[5]) {
    u64 total_bits = ctx->count * 8;
    u32 buffer_index = ctx->count % 64;
    u8 pad[128];
    int pad_len;

    // Паддинг: 0x80, затем нули, затем длина в битах (64 бита big-endian)
    pad[0] = 0x80;
    if (buffer_index < 56) {
        pad_len = 56 - buffer_index;
    } else {
        pad_len = 64 + 56 - buffer_index;
    }
    for (int i = 1; i < pad_len; i++)
        pad[i] = 0;

    // Добавляем длину в битах (big-endian)
    for (int i = 0; i < 8; i++)
        pad[pad_len + i] = (total_bits >> (56 - i*8)) & 0xff;

    sha1_update(ctx, pad, pad_len + 8);

    for (int i = 0; i < 5; i++)
        output[i] = ctx->h[i];
}

__device__ u32 swap32(u32 x) {
    return (x << 24) | ((x << 8) & 0x00FF0000) | ((x >> 8) & 0x0000FF00) | (x >> 24);
}

__device__ u8 hex_digit(u8 n) {
    return (n < 10) ? ('0' + n) : ('A' + n - 10);
}

__global__ void brute_kernel(
    const u8 *charset,
    int charset_len,
    int pw_len,
    const u8 *salt,
    int salt_len,
    const u32 *target,
    u64 *result_idx,
    u64 start_idx,
    u64 total_combs
) {
    u64 idx = start_idx + blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= start_idx + total_combs) return;

    // Генерация пароля
    u8 password[16] = {0};
    u64 n = idx;
    for (int i = pw_len-1; i >= 0; i--) {
        int c = n % charset_len;
        password[i] = charset[c];
        n /= charset_len;
    }

    // Проверяем, является ли пароль "123" (только для длины 3)
    int is_target = 0;
    if (pw_len == 3) {
        if (password[0] == '1' && password[1] == '2' && password[2] == '3') {
            is_target = 1;
        }
    }

    #if DEBUG
    if (is_target) {
        printf("===== DEBUG (password = 123) =====\\n");
        printf("idx = %llu\\n", idx);
        printf("password bytes: %c%c%c\\n", password[0], password[1], password[2]);

        // SHA1(password)
        sha1_ctx ctx1;
        sha1_init(&ctx1);
        sha1_update(&ctx1, password, pw_len);
        u32 digest1[5];
        sha1_final(&ctx1, digest1);

        printf("digest1 LE = %08x %08x %08x %08x %08x\\n",
               digest1[0], digest1[1], digest1[2], digest1[3], digest1[4]);

        // Формирование hex-строки (big-endian порядок)
        u8 hex[41] = {0};
        for (int i = 0; i < 5; i++) {
            u32 val = digest1[i];   // без swap!
            u8 b0 = (val >> 24) & 0xff;
            u8 b1 = (val >> 16) & 0xff;
            u8 b2 = (val >> 8) & 0xff;
            u8 b3 = val & 0xff;
            hex[i*8+0] = hex_digit((b0 >> 4) & 0xf);
            hex[i*8+1] = hex_digit(b0 & 0xf);
            hex[i*8+2] = hex_digit((b1 >> 4) & 0xf);
            hex[i*8+3] = hex_digit(b1 & 0xf);
            hex[i*8+4] = hex_digit((b2 >> 4) & 0xf);
            hex[i*8+5] = hex_digit(b2 & 0xf);
            hex[i*8+6] = hex_digit((b3 >> 4) & 0xf);
            hex[i*8+7] = hex_digit(b3 & 0xf);
        }
        printf("HEX_UPPER = %s\\n", hex);

        // SHA1(hex + salt)
        sha1_ctx ctx2;
        sha1_init(&ctx2);
        sha1_update(&ctx2, hex, 40);
        if (salt_len > 0)
            sha1_update(&ctx2, salt, salt_len);
        u32 digest2[5];
        sha1_final(&ctx2, digest2);

        printf("digest2 LE = %08x %08x %08x %08x %08x\\n",
               digest2[0], digest2[1], digest2[2], digest2[3], digest2[4]);

        printf("target LE = %08x %08x %08x %08x %08x\\n",
               target[0], target[1], target[2], target[3], target[4]);

        // Сравнение
        if (digest2[0] == target[0] &&
            digest2[1] == target[1] &&
            digest2[2] == target[2] &&
            digest2[3] == target[3] &&
            digest2[4] == target[4]) {
            printf(">>> MATCH! <<<\\n");
        } else {
            printf(">>> NO MATCH <<<\\n");
        }
        printf("=================\\n");
    }
    #endif

    // Обычное вычисление хеша и сравнение (то же самое, без отладки)
    sha1_ctx ctx1;
    sha1_init(&ctx1);
    sha1_update(&ctx1, password, pw_len);
    u32 digest1[5];
    sha1_final(&ctx1, digest1);

    u8 hex[40];
    for (int i = 0; i < 5; i++) {
        u32 val = digest1[i];   // без swap!
        u8 b0 = (val >> 24) & 0xff;
        u8 b1 = (val >> 16) & 0xff;
        u8 b2 = (val >> 8) & 0xff;
        u8 b3 = val & 0xff;
        hex[i*8+0] = hex_digit((b0 >> 4) & 0xf);
        hex[i*8+1] = hex_digit(b0 & 0xf);
        hex[i*8+2] = hex_digit((b1 >> 4) & 0xf);
        hex[i*8+3] = hex_digit(b1 & 0xf);
        hex[i*8+4] = hex_digit((b2 >> 4) & 0xf);
        hex[i*8+5] = hex_digit(b2 & 0xf);
        hex[i*8+6] = hex_digit((b3 >> 4) & 0xf);
        hex[i*8+7] = hex_digit(b3 & 0xf);
    }

    sha1_ctx ctx2;
    sha1_init(&ctx2);
    sha1_update(&ctx2, hex, 40);
    if (salt_len > 0)
        sha1_update(&ctx2, salt, salt_len);
    u32 digest2[5];
    sha1_final(&ctx2, digest2);

    if (digest2[0] == target[0] &&
        digest2[1] == target[1] &&
        digest2[2] == target[2] &&
        digest2[3] == target[3] &&
        digest2[4] == target[4]) {
        atomicCAS((unsigned long long*)result_idx, 0xFFFFFFFFFFFFFFFFull, idx);
    }
}
"""

def hex_to_u32_array(hex_str):
    """
    Преобразует hex-строку (40 символов) в массив из 5 u32 в том же порядке,
    в котором они хранятся в кернеле (big-endian порядок).
    Например, "5539e6cf62e7b1f17174463146ab7bcb8041a187"
    -> [0x5539e6cf, 0x62e7b1f1, 0x71744631, 0x46ab7bcb, 0x8041a187]
    """
    hex_str = hex_str.strip().upper()
    if len(hex_str) != 40:
        raise ValueError("Хеш должен быть 40 символов")
    groups = [hex_str[i:i+8] for i in range(0, 40, 8)]
    vals = [int(g, 16) for g in groups]
    return np.array(vals, dtype=np.uint32)

def run_length(pw_len, target_le, salt, charset, chunk_size=1000000):
    total = len(charset) ** pw_len
    print(f"Length {pw_len}: total {total} combinations")

    charset_gpu = cuda.to_device(charset)
    salt_gpu = cuda.to_device(np.frombuffer(salt, dtype=np.uint8))
    target_gpu = cuda.to_device(target_le)
    result_gpu = cuda.mem_alloc(8)
    cuda.memset_d8(result_gpu, 0xFF, 8)

    mod = SourceModule(
        kernel_code,
        options=[
            '-allow-unsupported-compiler',
            '-arch=sm_120',
            '-m64',
            '-Xcompiler', '/MD'
        ]
    )
    func = mod.get_function("brute_kernel")

    found = None
    start = 0
    while start < total:
        cur_chunk = min(chunk_size, total - start)
        grid_size = (cur_chunk + 255) // 256
        func(
            charset_gpu, np.int32(len(charset)), np.int32(pw_len),
            salt_gpu, np.int32(len(salt)),
            target_gpu, result_gpu,
            np.uint64(start), np.uint64(cur_chunk),
            block=(256,1,1), grid=(grid_size,1)
        )
        cuda.Context.synchronize()

        res = np.zeros(1, dtype=np.uint64)
        cuda.memcpy_dtoh(res, result_gpu)
        if res[0] != 0xFFFFFFFFFFFFFFFF:
            found = res[0]
            break
        start += cur_chunk
        print(f"  Progress: {start}/{total} ({start/total*100:.2f}%)", end='\r')

    if found is not None:
        password_chars = []
        n = found
        for i in range(pw_len):
            password_chars.append(chr(charset[n % len(charset)]))
            n //= len(charset)
        password = ''.join(password_chars)
        password = password[::-1]  # переворот
        return password
    else:
        return None

def main():
    print("=== GPU Bruteforcer for SHA1(HEX_UPPER(SHA1(pass)) + salt) ===")
    print()

    # Ввод хеша
    while True:
        hash_hex = input("Введите целевой хеш (40 hex символов): ").strip()
        if re.fullmatch(r'[0-9A-Fa-f]{40}', hash_hex):
            break
        print("Ошибка: хеш должен содержать ровно 40 шестнадцатеричных символов.")

    # Ввод соли
    salt_input = input("Введите соль (ASCII строка, например 72DD7DFA988F3F0ACE87A026840FA955864FEFE4): ").strip()
    salt = salt_input.encode()

    # Ввод длины пароля
    while True:
        try:
            pw_len = int(input("Введите длину пароля (целое число): "))
            if pw_len > 0:
                break
            else:
                print("Длина должна быть положительной.")
        except ValueError:
            print("Ошибка: введите целое число.")

    # Преобразование хеша
    target = hex_to_u32_array(hash_hex)

    # Набор символов (можно оставить по умолчанию или тоже спросить)
    charset_str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+-=[]{}|;:,.<>?`~"
    charset = np.array([ord(c) for c in charset_str], dtype=np.uint8)

    print("\nЗапуск брутфорса...")
    found = run_length(pw_len, target, salt, charset)

    if found:
        print(f"\n✅ Пароль найден: {found}")
    else:
        print("\n❌ Пароль не найден в заданной длине.")

if __name__ == "__main__":
    main()