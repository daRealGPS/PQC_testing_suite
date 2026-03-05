#define _GNU_SOURCE
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>
#if defined(__x86_64__) || defined(__i386__)
#include <x86intrin.h>
#endif
#include <time.h>
#include <pthread.h>
#include <sched.h>
#include "thpool.h"
#include <unistd.h>

#ifndef MODE
#define MODE 1
#endif

#ifndef DEBUG
#define DEBUG 0 
#endif

#ifndef MAX_THREADS
#if defined(__x86_64__) || defined(__i386__)
#define MAX_THREADS 10
#elif defined(__aarch64__) || defined(__arm__)
#define MAX_THREADS 16
#else
#define MAX_THREADS 4 
#endif
#endif

#ifndef THREAD_AFFINITY_ENABLED
#define THREAD_AFFINITY_ENABLED 1
#endif

#define CACHE_LINE_SIZE 64
#define MICROSECONDS_IN_SECOND 1e6
#define NUM_KEYS 10

typedef struct thread_data_t {
    size_t message_len;
    int thread_num; 
    char flush;
    double avg_time;   
    double throughput; 
} thread_data_t;

void cleanup(uint8_t **public_keys, OQS_SIG_STFL_SECRET_KEY **secret_keys,
                  uint8_t *message, uint8_t **signatures,
                  size_t *signature_lens, OQS_SIG_STFL *sig, int num_keys);

int get_core_id(int thread_num) {
    int core_id = 0;
#if defined(__x86_64__) || defined(__i386__)
    core_id = thread_num % MAX_THREADS;
#elif defined(__aarch64__) || defined(__arm__)
    int core_order[MAX_THREADS] = {0, 2, 4, 6, 8, 10, 12, 14,
                                   1, 3, 5, 7, 9, 11, 13, 15};
    core_id = core_order[thread_num % MAX_THREADS];
#else
    core_id = thread_num % MAX_THREADS;
#endif
    return core_id;
}

void set_thread_affinity(pthread_t thread, int core_id) {
#if THREAD_AFFINITY_ENABLED
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(core_id, &cpuset);
    int rc = pthread_setaffinity_np(thread, sizeof(cpu_set_t), &cpuset);
    if (rc != 0) {
        fprintf(stderr, "ERROR: pthread_setaffinity_np failed for thread %lu on core %d\n", thread, core_id);
    } else {
#if DEBUG
        printf("Thread %lu set to core %d\n", thread, core_id);
#endif
    }
#else
    (void)thread;
    (void)core_id;
#endif
}

static inline void flush_cache(void *ptr, size_t len) {
    uintptr_t start = (uintptr_t)ptr & ~(CACHE_LINE_SIZE - 1);
    uintptr_t end = ((uintptr_t)ptr + len + CACHE_LINE_SIZE - 1) & ~(CACHE_LINE_SIZE - 1);

#if defined(__x86_64__) || defined(__i386__)
    for (uintptr_t addr = start; addr < end; addr += CACHE_LINE_SIZE) {
        __builtin_ia32_clflush((void *)addr);
    }
    _mm_mfence();
#elif defined(__aarch64__) || defined(__arm__)
    for (uintptr_t addr = start; addr < end; addr += CACHE_LINE_SIZE) {
        asm volatile ("dc civac, %0" :: "r" (addr) : "memory");
    }
    asm volatile("dsb ish" ::: "memory");
    asm volatile("isb" ::: "memory");
#else
    (void)ptr;
    (void)len;
#endif
}

OQS_STATUS do_nothing_save(uint8_t *sk_buf, size_t sk_buf_len, void *context) {
    (void)sk_buf;
    (void)sk_buf_len;
    (void)context;
    return OQS_SUCCESS; 
}

OQS_STATUS allocate_keys_and_signatures_xmss(OQS_SIG_STFL *sig, int num_keys,
                                             uint8_t ***public_keys, OQS_SIG_STFL_SECRET_KEY ***secret_keys,
                                             uint8_t ***signatures, size_t **signature_lens) {
    *public_keys = malloc(num_keys * sizeof(uint8_t *));
    *secret_keys = malloc(num_keys * sizeof(OQS_SIG_STFL_SECRET_KEY *));
    *signatures = malloc(num_keys * sizeof(uint8_t *));
    *signature_lens = malloc(num_keys * sizeof(size_t));

    if (!(*public_keys) || !(*secret_keys) || !(*signatures) || !(*signature_lens)) {
        fprintf(stderr, "ERROR [allocate_keys_and_signatures_xmss]: Memory allocation failed.\n");
        return OQS_ERROR;
    }

    for (int i = 0; i < num_keys; i++) {
        (*public_keys)[i] = malloc(sig->length_public_key);
        (*secret_keys)[i] = OQS_SIG_STFL_SECRET_KEY_new(sig->method_name);
        (*signatures)[i] = malloc(sig->length_signature);

        if (!(*public_keys)[i] || !(*secret_keys)[i] || !(*signatures)[i]) {
            fprintf(stderr, "ERROR [allocate_keys_and_signatures_xmss]: Memory allocation failed at index %d.\n", i);
            cleanup(*public_keys, *secret_keys, NULL, *signatures, *signature_lens, sig, i + 1);
            return OQS_ERROR;
        }
    }
    return OQS_SUCCESS;
}

OQS_STATUS generate_keypairs_xmss(OQS_SIG_STFL *sig, int num_keys, uint8_t **public_keys, OQS_SIG_STFL_SECRET_KEY **secret_keys) {
    for (int i = 0; i < num_keys; i++) {
        
        OQS_SIG_STFL_SECRET_KEY_SET_store_cb(secret_keys[i], do_nothing_save, NULL);

        OQS_STATUS status = OQS_SIG_STFL_keypair(sig, public_keys[i], secret_keys[i]);
        if (status != OQS_SUCCESS) {
            fprintf(stderr, "ERROR [generate_keypairs_xmss]: OQS_SIG_STFL_keypair failed at iteration %d.\n", i);
            return OQS_ERROR;
        }
    }
    return OQS_SUCCESS;
}

OQS_STATUS sign_message_xmss(OQS_SIG_STFL *sig, int num_keys, uint8_t **signatures, size_t *signature_lens,
                             uint8_t *message, size_t message_len, OQS_SIG_STFL_SECRET_KEY **secret_keys,
                             char flush, double *total_time) {
    for (int i = 0; i < num_keys; i++) {
        if (flush) {
            flush_cache(secret_keys[i], sig->length_secret_key);
            flush_cache(message, message_len);
            flush_cache(signatures[i], signature_lens[i]);
        }

        struct timespec start, end;
        clock_gettime(CLOCK_MONOTONIC, &start);

        
        OQS_SIG_STFL_SECRET_KEY_SET_store_cb(secret_keys[i], do_nothing_save, NULL);

        OQS_STATUS status = OQS_SIG_STFL_sign(sig, signatures[i], &signature_lens[i],
                                              message, message_len, secret_keys[i]);
        clock_gettime(CLOCK_MONOTONIC, &end);

        if (status != OQS_SUCCESS) {
            fprintf(stderr, "ERROR [sign_message_xmss]: OQS_SIG_STFL_sign failed at iteration %d.\n", i);
            return OQS_ERROR;
        }

        double elapsed_time = (end.tv_sec - start.tv_sec) * MICROSECONDS_IN_SECOND +
                              (end.tv_nsec - start.tv_nsec) / 1e3;
        *total_time += elapsed_time;
    }
    return OQS_SUCCESS;
}

OQS_STATUS verify_signatures_xmss(OQS_SIG_STFL *sig, int num_keys, uint8_t **signatures, size_t *signature_lens,
                                  uint8_t *message, size_t message_len, uint8_t **public_keys,
                                  char flush, double *total_time) {
    for (int i = 0; i < num_keys; i++) {
        if (flush) {
            flush_cache(public_keys[i], sig->length_public_key);
            flush_cache(message, message_len);
            flush_cache(signatures[i], signature_lens[i]);
        }

        struct timespec start, end;
        clock_gettime(CLOCK_MONOTONIC, &start);
        OQS_STATUS status = OQS_SIG_STFL_verify(sig, message, message_len,
                                                signatures[i], signature_lens[i], public_keys[i]);
        clock_gettime(CLOCK_MONOTONIC, &end);

        if (status != OQS_SUCCESS) {
            fprintf(stderr, "ERROR [verify_signatures_xmss]: OQS_SIG_STFL_verify failed at iteration %d.\n", i);
            return OQS_ERROR;
        }

        double elapsed_time = (end.tv_sec - start.tv_sec) * MICROSECONDS_IN_SECOND +
                              (end.tv_nsec - start.tv_nsec) / 1e3;
        *total_time += elapsed_time;
    }
    return OQS_SUCCESS;
}

void cleanup(uint8_t **public_keys, OQS_SIG_STFL_SECRET_KEY **secret_keys,
                  uint8_t *message, uint8_t **signatures,
                  size_t *signature_lens, OQS_SIG_STFL *sig, int num_keys) {
    if (public_keys) {
        for (int i = 0; i < num_keys; i++) {
            if (public_keys[i]) {
                OQS_MEM_insecure_free(public_keys[i]);
            }
        }
        OQS_MEM_insecure_free(public_keys);
    }

    if (secret_keys) {
        for (int i = 0; i < num_keys; i++) {
            if (secret_keys[i]) {
                OQS_SIG_STFL_SECRET_KEY_free(secret_keys[i]);
            }
        }
        OQS_MEM_insecure_free(secret_keys);
    }

    if (signatures) {
        for (int i = 0; i < num_keys; i++) {
            if (signatures[i]) {
                OQS_MEM_insecure_free(signatures[i]);
            }
        }
        OQS_MEM_insecure_free(signatures);
    }

    if (signature_lens) {
        OQS_MEM_insecure_free(signature_lens);
    }

    if (message) {
        OQS_MEM_insecure_free(message);
    }

    if (sig) {
        OQS_SIG_STFL_free(sig);
    }
}

void thread_function(void *arg) {
    thread_data_t *data = (thread_data_t *)arg;
    data->avg_time = 0.0;
    data->throughput = 0.0;
    double total_time = 0.0;
    int num_keys = NUM_KEYS;

    int core_id = get_core_id(data->thread_num);
    set_thread_affinity(pthread_self(), core_id);

    OQS_SIG_STFL *sig = NULL;
    OQS_SIG_STFL_SECRET_KEY **secret_keys = NULL;
    uint8_t **public_keys = NULL, **signatures = NULL;
    size_t *signature_lens = NULL;
    uint8_t *message = NULL;
    size_t message_len = data->message_len;
    OQS_STATUS status;

#if MODE == 0 
    sig = OQS_SIG_STFL_new(OQS_SIG_STFL_alg_xmss_sha256_h10);
    if (sig == NULL) {
        fprintf(stderr, "ERROR [thread_function]: %s was not enabled at compile-time.\n", OQS_SIG_STFL_alg_xmss_sha256_h10);
        return;
    }

    status = allocate_keys_and_signatures_xmss(sig, num_keys, &public_keys, &secret_keys, &signatures, &signature_lens);
    if (status != OQS_SUCCESS) {
        OQS_SIG_STFL_free(sig);
        return;
    }

    message = malloc(message_len);
    if (message == NULL) {
        fprintf(stderr, "ERROR [thread_function]: Memory allocation failed for message.\n");
        cleanup(public_keys, secret_keys, NULL, signatures, signature_lens, sig, num_keys);
        return;
    }
    OQS_randombytes(message, message_len);

    status = generate_keypairs_xmss(sig, num_keys, public_keys, secret_keys);
    if (status != OQS_SUCCESS) {
        cleanup(public_keys, secret_keys, message, signatures, signature_lens, sig, num_keys);
        return;
    }

    status = sign_message_xmss(sig, num_keys, signatures, signature_lens, message, message_len, secret_keys,
                               data->flush, &total_time);
    if (status != OQS_SUCCESS) {
        cleanup(public_keys, secret_keys, message, signatures, signature_lens, sig, num_keys);
        return;
    }

    data->avg_time = total_time / num_keys;
    data->throughput = MICROSECONDS_IN_SECOND / data->avg_time;

#if DEBUG
    if (data->flush) {
        printf("Thread %d: Message Size: %ld, Average signing time (Flush): %f microseconds on core %d\n",
               data->thread_num, message_len, data->avg_time, core_id);
    } else {
        printf("Thread %d: Message Size: %ld, Average signing time: %f microseconds on core %d\n",
               data->thread_num, message_len, data->avg_time, core_id);
    }
#endif
    cleanup(public_keys, secret_keys, message, signatures, signature_lens, sig, num_keys);

#else 
    sig = OQS_SIG_STFL_new(OQS_SIG_STFL_alg_xmss_sha256_h10);
    if (sig == NULL) {
        fprintf(stderr, "ERROR [thread_function]: %s was not enabled at compile-time.\n", OQS_SIG_STFL_alg_xmss_sha256_h10);
        return;
    }

    status = allocate_keys_and_signatures_xmss(sig, num_keys, &public_keys, &secret_keys, &signatures, &signature_lens);
    if (status != OQS_SUCCESS) {
        OQS_SIG_STFL_free(sig);
        return;
    }

    message = malloc(message_len);
    if (message == NULL) {
        fprintf(stderr, "ERROR [thread_function]: Memory allocation failed for message.\n");
        cleanup(public_keys, secret_keys, NULL, signatures, signature_lens, sig, num_keys);
        return;
    }
    OQS_randombytes(message, message_len);

    status = generate_keypairs_xmss(sig, num_keys, public_keys, secret_keys);
    if (status != OQS_SUCCESS) {
        cleanup(public_keys, secret_keys, message, signatures, signature_lens, sig, num_keys);
        return;
    }

    status = sign_message_xmss(sig, num_keys, signatures, signature_lens, message, message_len, secret_keys,
                               data->flush, &total_time);
    if (status != OQS_SUCCESS) {
        cleanup(public_keys, secret_keys, message, signatures, signature_lens, sig, num_keys);
        return;
    }
    
    for (int i = 0; i < num_keys; i++) {
        OQS_SIG_STFL_SECRET_KEY_free(secret_keys[i]);
    }
    OQS_MEM_insecure_free(secret_keys);
    secret_keys = NULL;
#endif

    total_time = 0;
    status = verify_signatures_xmss(sig, num_keys, signatures, signature_lens, message, message_len,
                                    public_keys, data->flush, &total_time);
    if (status != OQS_SUCCESS) {
        cleanup(public_keys, NULL, message, signatures, signature_lens, sig, num_keys);
        return;
    }

    data->avg_time = total_time / num_keys;
    data->throughput = MICROSECONDS_IN_SECOND / data->avg_time;

#if DEBUG
    if (data->flush) {
        printf("Thread %d: Message Size: %ld, Average verification time (Flush): %f microseconds on core %d\n",
               data->thread_num, message_len, data->avg_time, core_id);
    } else {
        printf("Thread %d: Message Size: %ld, Average verification time: %f microseconds on core %d\n",
               data->thread_num, message_len, data->avg_time, core_id);
    }
#endif

    cleanup(public_keys, NULL, message, signatures, signature_lens, sig, num_keys);

}

int main(int argc, char **argv) {
    int num_threads;
    size_t message_len;

    if (argc < 2) {
        fprintf(stderr, "Usage: %s <num_threads> <msg_len1> <flush1> ... <msg_lenN> <flushN>\n", argv[0]);
        return EXIT_FAILURE;
    }
    num_threads = atoi(argv[1]);
    if (num_threads > MAX_THREADS) {
        fprintf(stderr, "ERROR [main]: Number of threads exceeds maximum allowed (%d) for this architecture.\n", MAX_THREADS);
        return EXIT_FAILURE;
    }
    if (argc != 2 + num_threads * 2) {
        fprintf(stderr, "ERROR [main]: Incorrect number of arguments.\n");
        fprintf(stderr, "Usage: %s <num_threads> <msg_len1> <flush1> ... <msg_lenN> <flushN>\n", argv[0]);
        return EXIT_FAILURE;
    }

    OQS_init();

    threadpool thpool = thpool_init(num_threads);
    thread_data_t *thread_args = malloc(num_threads * sizeof(thread_data_t));

    if (!thpool || !thread_args) {
        fprintf(stderr, "ERROR [main]: Failed to allocate memory for threadpool or thread_args.\n");
        return EXIT_FAILURE;
    }

    for (int i = 0; i < num_threads; i++) {
        thread_args[i].thread_num = i;
        thread_args[i].avg_time = 0.0;
        thread_args[i].throughput = 0.0;
        int arg_index = 2 + i * 2;        
        int flush_index = arg_index + 1;  

        thread_args[i].message_len = strtoul(argv[arg_index], NULL, 10);
        thread_args[i].flush = atoi(argv[flush_index]);

        if (thpool_add_work(thpool, thread_function, (void *)&thread_args[i]) != 0) {
            fprintf(stderr, "ERROR [main]: Error adding work to threadpool.\n");
            OQS_MEM_insecure_free(thread_args);
            return EXIT_FAILURE;
        }
    }

    thpool_wait(thpool);
    thpool_destroy(thpool);

    
    double total_throughput = 0.0;
    for (int i = 0; i < num_threads; i++) {
        total_throughput += thread_args[i].throughput;
    }
    double avg_throughput = total_throughput / num_threads;

    
#if MODE == 0
    const char *mode_str = "Signing";
#else
    const char *mode_str = "Verification";
#endif
    printf("Mode: %s\n", mode_str);
    printf("Average Throughput: %f operations per second\n", avg_throughput);

    for (int i = 0; i < num_threads; i++) {
        printf("Thread %d: Message Length: %lu bytes, Throughput: %f ops/sec\n",
               i, thread_args[i].message_len, thread_args[i].throughput);
    }

    OQS_MEM_insecure_free(thread_args);
    printf("Destroyed and freed resources.\n");

    OQS_destroy();
    return EXIT_SUCCESS;
}
