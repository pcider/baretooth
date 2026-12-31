/* SPDX-License-Identifier: AGPL-3.0-or-later
 * Additional permission under AGPL section 7: see ADDITIONAL-PERMISSION.md
 *
 * Where the processor's time goes, for the ESP32-C3 and C6 (SOFTBR_PROFILER, off by default). About 2000 times a second,
 * at random intervals (the radio works in a rhythm of 625 us), an interrupt above all others notes which instruction was
 * next and for whom: a task, or an interrupt. It uses system timer alarm 1, which nothing else has on a chip with one
 * core. It also sees code that runs with interrupts masked by FreeRTOS, since its priority is above that mask; only code
 * that clears the global interrupt bit stays hidden, and shows up at its end. tools/profile.py makes a table of it. */
#include "sdkconfig.h"
#if CONFIG_IDF_TARGET_ARCH_RISCV /* PlatformIO compiles every file in src/, for the ESP32-S3 too */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_attr.h"
#include "esp_cpu.h"
#include "esp_heap_caps.h"
#include "esp_intr_alloc.h"
#include "esp_random.h"
#include "esp_rom_sys.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hal/systimer_ll.h"
#include "riscv/csr.h"
#include "riscv/interrupt.h"
#include "soc/interrupts.h"

#ifndef SOFTBR_PROFILER_WAIT_S
#define SOFTBR_PROFILER_WAIT_S 40 /* from the start to the first sample: time to connect and to start playing */
#endif
#ifndef SOFTBR_PROFILER_WINDOWS
#define SOFTBR_PROFILER_WINDOWS 3
#endif

#define ALARM   1u
#define COUNTER 0u /* esp_timer's, 16 MHz */
#define PRIO    6  /* above RVHAL_EXCM_LEVEL */
#define MOST    12000u
#define NAMES   24u
#define IN_ISR  0xFFu

extern void *volatile pxCurrentTCBs[];
extern volatile UBaseType_t port_uxInterruptNesting[];

typedef struct { uint32_t pc, ra; } sample_t;
static sample_t *s_at;
static uint8_t  *s_who;
void softbr_prof_start(void);
static uint32_t  s_size, s_rnd = 0x1234567u;
static volatile uint32_t s_n;
static void *s_task[NAMES];
static char  s_name[NAMES][configMAX_TASK_NAME_LEN];

IRAM_ATTR __attribute__((always_inline)) static inline void next_alarm(void)
{
    s_rnd = s_rnd * 1664525u + 12345u;
    systimer_ll_counter_snapshot(&SYSTIMER, COUNTER);
    while (!systimer_ll_is_counter_value_valid(&SYSTIMER, COUNTER)) { }
    const uint32_t lo = systimer_ll_get_counter_value_low(&SYSTIMER, COUNTER);
    const uint32_t hi = systimer_ll_get_counter_value_high(&SYSTIMER, COUNTER);
    const uint64_t t = (((uint64_t)hi << 32) | lo) + 16u * 250u + (s_rnd >> 19); /* 250 to 762 us */
    systimer_ll_enable_alarm(&SYSTIMER, ALARM, false);
    systimer_ll_set_alarm_target(&SYSTIMER, ALARM, t);
    systimer_ll_apply_alarm_value(&SYSTIMER, ALARM);
    systimer_ll_enable_alarm(&SYSTIMER, ALARM, true);
}

IRAM_ATTR static void on_alarm(void *arg)
{
    (void)arg;
    const uint32_t pc = RV_READ_CSR(mepc);
    systimer_ll_clear_alarm_int(&SYSTIMER, ALARM);
    const uint32_t n = s_n;
    if (n >= s_size) return;
    void *const *tcb = pxCurrentTCBs[0];
    uint8_t who = IN_ISR;
    uint32_t ra = 0;
    if (port_uxInterruptNesting[0] <= 1u) {
        ra = ((const uint32_t *)tcb[0])[1]; /* the frame of the interrupted task: mepc, ra, ... */
        for (who = 0; who < NAMES - 1u && s_task[who] != tcb && s_task[who] != NULL; who++) { }
        s_task[who] = (void *)tcb;
    }
    s_at[n]  = (sample_t){ pc, ra };
    s_who[n] = who;
    s_n = n + 1u;
    next_alarm();
}

static void names(void)
{
    for (uint32_t i = 0; i < NAMES && s_task[i] != NULL; i++) {
        strlcpy(s_name[i], pcTaskGetName((TaskHandle_t)s_task[i]), sizeof(s_name[i])); /* the tasks of a link stay */
    }
}

static void prof_task(void *arg)
{
    (void)arg;
    intr_handle_t h;
    vTaskDelay(pdMS_TO_TICKS(SOFTBR_PROFILER_WAIT_S * 1000));
    const size_t big = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    s_size = big > 20000u ? (big - 16000u) / (sizeof(sample_t) + 1u) : 0u;
    if (s_size > MOST) s_size = MOST;
    s_at  = heap_caps_malloc(s_size * sizeof(sample_t), MALLOC_CAP_8BIT);
    s_who = heap_caps_malloc(s_size, MALLOC_CAP_8BIT);
    /* a C function above level 3 is refused with a handler, though on RISC-V all levels go through the same entry */
    if (s_size == 0u || !s_at || !s_who ||
        esp_intr_alloc(ETS_SYSTIMER_TARGET1_INTR_SOURCE, ESP_INTR_FLAG_LEVEL3 | ESP_INTR_FLAG_IRAM, on_alarm, NULL, &h) != ESP_OK) {
        printf("PROF no memory or no interrupt\n");
        vTaskDelete(NULL);
        return;
    }
    esprv_int_set_priority(esp_intr_get_intno(h), PRIO);
    s_rnd ^= esp_random();
    systimer_ll_connect_alarm_counter(&SYSTIMER, ALARM, COUNTER);
    systimer_ll_enable_alarm_oneshot(&SYSTIMER, ALARM);
    systimer_ll_clear_alarm_int(&SYSTIMER, ALARM);
    systimer_ll_enable_alarm_int(&SYSTIMER, ALARM, true);
    for (int w = 1; w <= SOFTBR_PROFILER_WINDOWS; w++) {
        s_n = 0;
        memset(s_task, 0, sizeof(s_task));
        const TickType_t t0 = xTaskGetTickCount();
        const uint32_t c0 = esp_cpu_get_cycle_count();
        next_alarm();
        while (s_n < s_size) vTaskDelay(1);
        const uint32_t ms = (uint32_t)(xTaskGetTickCount() - t0) * portTICK_PERIOD_MS;
        const uint32_t cycles = esp_cpu_get_cycle_count() - c0; /* the counter stands still while the processor waits */
        names();
        printf("PROF window %d of %d: %lu samples in %lu ms, %lu cycles at %lu MHz\n", w, SOFTBR_PROFILER_WINDOWS,
               (unsigned long)s_size, (unsigned long)ms, (unsigned long)cycles, (unsigned long)esp_rom_get_cpu_ticks_per_us());
        for (uint32_t i = 0; i < NAMES && s_task[i] != NULL; i++) printf("PROF task %lu %s\n", (unsigned long)i, s_name[i]);
        for (uint32_t i = 0; i < s_size; i += 6u) {
            char l[6 * 22 + 24];
            int k = snprintf(l, sizeof(l), "PS %lx", (unsigned long)i);
            for (uint32_t j = i; j < i + 6u && j < s_size; j++) {
                k += snprintf(l + k, sizeof(l) - (size_t)k, " %x,%lx,%lx", s_who[j], (unsigned long)s_at[j].pc, (unsigned long)s_at[j].ra);
            }
            puts(l);
            if (i % 192u == 0u) vTaskDelay(1); /* let the USB port keep up */
        }
        printf("PROF end %d\n", w);
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
    systimer_ll_enable_alarm_int(&SYSTIMER, ALARM, false);
    esp_intr_free(h);
    free(s_at);
    free(s_who);
    vTaskDelete(NULL);
}

/* before app_main; nothing calls it (CMakeLists.txt has the linker keep it) */
__attribute__((constructor)) void softbr_prof_start(void)
{
    (void)xTaskCreate(prof_task, "prof", 3072, NULL, 1, NULL);
}
#endif /* CONFIG_IDF_TARGET_ARCH_RISCV */
