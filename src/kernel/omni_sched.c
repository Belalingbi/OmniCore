#include "omni_sched.h"
#include "omni_freestanding.h"

static void safe_copy_name(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0u) return;
    if (!src) {
        src = "task";
    }
    size_t i = 0u;
    while (i + 1u < dst_cap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static bool is_runnable_state(OmniTaskState st) {
    return (st == OMNI_TASK_READY || st == OMNI_TASK_RUNNING);
}

static int find_next_runnable(const OmniScheduler *sched, int start_after) {
    if (!sched || sched->task_count == 0u) return -1;

    for (size_t step = 1u; step <= sched->task_count; step++) {
        int idx = (int)(((size_t)(start_after + 1) + (step - 1u)) % sched->task_count);
        const OmniTask *t = &sched->tasks[idx];
        if (t->state != OMNI_TASK_UNUSED && is_runnable_state(t->state)) {
            return idx;
        }
    }
    return -1;
}

static void apply_cr3_switch(const OmniTask *next, uint64_t *simulated_cr3) {
    if (!next) return;
#if defined(OMNI_KERNEL_BARE_METAL)
    (void)simulated_cr3;
    if (next->ctx.cr3 != 0ULL) {
        __asm__ volatile("mov %0, %%cr3" : : "r"(next->ctx.cr3) : "memory");
    }
#else
    if (simulated_cr3) {
        *simulated_cr3 = next->ctx.cr3;
    }
#endif
}

void omni_sched_init(OmniScheduler *sched) {
    if (!sched) return;
    memset(sched, 0, sizeof(*sched));
    sched->current_idx = -1;
}

int omni_sched_add_task(
    OmniScheduler *sched,
    uint32_t tid,
    const char *name,
    OmniPersonality personality,
    uint64_t entry_rip,
    uint64_t stack_top,
    uint64_t cr3_phys,
    uint32_t quantum_ticks
) {
    if (!sched || sched->task_count >= OMNI_SCHED_MAX_TASKS) return -1;
    if (tid == 0u) return -1;

    for (size_t i = 0; i < sched->task_count; i++) {
        if (sched->tasks[i].state != OMNI_TASK_UNUSED && sched->tasks[i].tid == tid) {
            return -1; /* Duplicate TID rejected */
        }
    }

    size_t idx = sched->task_count++;
    OmniTask *t = &sched->tasks[idx];
    memset(t, 0, sizeof(*t));

    t->tid = tid;
    safe_copy_name(t->name, sizeof(t->name), name);
    t->personality = personality;
    t->state = OMNI_TASK_READY;
    t->quantum_ticks = (quantum_ticks > 0u) ? quantum_ticks : 1u;
    t->remaining_ticks = t->quantum_ticks;
    t->ctx.rip = entry_rip;
    t->ctx.rsp = stack_top & ~0xFULL;
    t->ctx.cr3 = cr3_phys;

    if (sched->current_idx < 0) {
        sched->current_idx = (int)idx;
        t->state = OMNI_TASK_RUNNING;
    }
    return (int)idx;
}

bool omni_sched_set_state(OmniScheduler *sched, uint32_t tid, OmniTaskState new_state) {
    if (!sched) return false;
    for (size_t i = 0; i < sched->task_count; i++) {
        OmniTask *t = &sched->tasks[i];
        if (t->state != OMNI_TASK_UNUSED && t->tid == tid) {
            t->state = new_state;
            if (new_state == OMNI_TASK_READY && t->remaining_ticks == 0u) {
                t->remaining_ticks = t->quantum_ticks;
            }
            if ((int)i == sched->current_idx && !is_runnable_state(new_state)) {
                int next_idx = find_next_runnable(sched, sched->current_idx);
                if (next_idx >= 0) {
                    sched->current_idx = next_idx;
                    sched->tasks[next_idx].state = OMNI_TASK_RUNNING;
                    if (sched->tasks[next_idx].remaining_ticks == 0u) {
                        sched->tasks[next_idx].remaining_ticks = sched->tasks[next_idx].quantum_ticks;
                    }
                    sched->context_switches++;
                } else {
                    sched->current_idx = -1;
                }
            }
            return true;
        }
    }
    return false;
}

const OmniTask *omni_sched_current(const OmniScheduler *sched) {
    if (!sched || sched->current_idx < 0 || (size_t)sched->current_idx >= sched->task_count) {
        return NULL;
    }
    const OmniTask *t = &sched->tasks[sched->current_idx];
    if (t->state == OMNI_TASK_UNUSED || !is_runnable_state(t->state)) {
        return NULL;
    }
    return t;
}

const OmniTask *omni_sched_tick(OmniScheduler *sched, uint64_t *simulated_cr3) {
    if (!sched || sched->task_count == 0u) return NULL;
    sched->timer_ticks++;

    if (sched->current_idx < 0 || !is_runnable_state(sched->tasks[sched->current_idx].state)) {
        int first = find_next_runnable(sched, -1);
        if (first < 0) return NULL;
        sched->current_idx = first;
        sched->tasks[first].state = OMNI_TASK_RUNNING;
        sched->tasks[first].remaining_ticks = sched->tasks[first].quantum_ticks;
        apply_cr3_switch(&sched->tasks[first], simulated_cr3);
        return &sched->tasks[first];
    }

    OmniTask *curr = &sched->tasks[sched->current_idx];
    curr->total_ticks++;
    if (curr->remaining_ticks > 0u) {
        curr->remaining_ticks--;
    }

    if (curr->remaining_ticks == 0u) {
        curr->state = OMNI_TASK_READY;
        int next_idx = find_next_runnable(sched, sched->current_idx);
        if (next_idx >= 0) {
            if (next_idx != sched->current_idx) {
                sched->context_switches++;
            }
            sched->current_idx = next_idx;
            OmniTask *next = &sched->tasks[next_idx];
            next->state = OMNI_TASK_RUNNING;
            next->remaining_ticks = next->quantum_ticks;
            apply_cr3_switch(next, simulated_cr3);
            return next;
        }
        curr->state = OMNI_TASK_RUNNING;
        curr->remaining_ticks = curr->quantum_ticks;
        return curr;
    }

    return curr;
}
