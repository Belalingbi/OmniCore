#ifndef OMNI_SCHED_H
#define OMNI_SCHED_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omnimmu_paging.h"
#include "seccomp_omni.h"

#define OMNI_SCHED_MAX_TASKS 32u

typedef enum {
    OMNI_TASK_UNUSED = 0,
    OMNI_TASK_READY,
    OMNI_TASK_RUNNING,
    OMNI_TASK_BLOCKED,
    OMNI_TASK_TERMINATED
} OmniTaskState;

typedef struct {
    uint64_t rsp;
    uint64_t rip;
    uint64_t rbx;
    uint64_t rbp;
    uint64_t r12;
    uint64_t r13;
    uint64_t r14;
    uint64_t r15;
    uint64_t cr3;
} OmniTaskCpuContext;

typedef struct {
    uint32_t tid;
    char name[32];
    OmniPersonality personality;
    OmniTaskState state;
    uint32_t quantum_ticks;
    uint32_t remaining_ticks;
    uint64_t total_ticks;
    OmniTaskCpuContext ctx;
} OmniTask;

typedef struct {
    OmniTask tasks[OMNI_SCHED_MAX_TASKS];
    size_t task_count;
    int current_idx;
    uint64_t context_switches;
    uint64_t timer_ticks;
} OmniScheduler;

void omni_sched_init(OmniScheduler *sched);

int omni_sched_add_task(
    OmniScheduler *sched,
    uint32_t tid,
    const char *name,
    OmniPersonality personality,
    uint64_t entry_rip,
    uint64_t stack_top,
    uint64_t cr3_phys,
    uint32_t quantum_ticks
);

bool omni_sched_set_state(OmniScheduler *sched, uint32_t tid, OmniTaskState new_state);
const OmniTask *omni_sched_current(const OmniScheduler *sched);
const OmniTask *omni_sched_tick(OmniScheduler *sched, uint64_t *simulated_cr3);

#endif /* OMNI_SCHED_H */
