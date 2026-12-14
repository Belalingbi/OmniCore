#include "udal_iommu.h"
#include <stdio.h>
#include <string.h>

void udal_init(UDALManager *mgr) {
    if (!mgr) return;
    memset(mgr, 0, sizeof(*mgr));
}

bool udal_iommu_check_dma(const UDALIommuDomain *dom, uint64_t addr, size_t len) {
    if (!dom || len == 0u) return false;
    if (addr < dom->dma_allowed_base) return false;
    if ((uint64_t)len > dom->dma_allowed_size) return false;
    if ((addr - dom->dma_allowed_base) > (dom->dma_allowed_size - (uint64_t)len)) return false;
    return true;
}

int udal_register_isolated_driver(
    UDALManager *mgr,
    const char *name,
    UDALDeviceClass dclass,
    UDALPcieBdf bdf,
    uint64_t dma_base,
    uint64_t dma_size,
    int (*init_fn)(void),
    int (*io_fn)(const void *, size_t)
) {
    if (!mgr || mgr->driver_count >= UDAL_MAX_DRIVERS || dma_size == 0ULL) return -1;
    int id = 200 + (int)mgr->driver_count;
    UDALIsolatedDriver *drv = &mgr->drivers[mgr->driver_count++];
    memset(drv, 0, sizeof(*drv));
    drv->driver_id = id;
    snprintf(drv->name, sizeof(drv->name), "%s", name ? name : "driver");
    drv->dclass = dclass;
    drv->iommu.domain_id = (uint32_t)(10u + mgr->driver_count);
    drv->iommu.bdf = bdf;
    drv->iommu.dma_allowed_base = dma_base;
    drv->iommu.dma_allowed_size = dma_size;
    drv->max_restarts = 3u;
    drv->init = init_fn;
    drv->handle_io = io_fn;
    drv->is_healthy = (init_fn ? (init_fn() == 0) : true);
    return id;
}

bool udal_bind_interrupt(UDALManager *mgr, uint8_t vector, UDALInterruptType type, int driver_id, bool rt_prio) {
    if (!mgr || mgr->irq_count >= UDAL_MAX_IRQ_VECTORS) return false;
    UDALIrqDescriptor *irq = &mgr->irq_table[mgr->irq_count++];
    memset(irq, 0, sizeof(*irq));
    irq->vector = vector;
    irq->type = type;
    irq->bound_driver_id = driver_id;
    irq->realtime_priority = rt_prio;
    return true;
}

bool udal_handle_interrupt(UDALManager *mgr, uint8_t vector, const void *payload, size_t payload_sz) {
    if (!mgr) return false;
    for (size_t i = 0; i < mgr->irq_count; i++) {
        if (mgr->irq_table[i].vector == vector) {
            if (mgr->irq_table[i].masked) return false;
            mgr->irq_table[i].trigger_count++;
            for (size_t j = 0; j < mgr->driver_count; j++) {
                if (mgr->drivers[j].driver_id == mgr->irq_table[i].bound_driver_id) {
                    if (!mgr->drivers[j].is_healthy || mgr->drivers[j].quarantined) return false;
                    return (mgr->drivers[j].handle_io ? mgr->drivers[j].handle_io(payload, payload_sz) == 0 : true);
                }
            }
        }
    }
    return false;
}

bool udal_validate_and_io(UDALManager *mgr, int driver_id, uint64_t dma_addr, const void *payload, size_t size) {
    if (!mgr) return false;
    for (size_t i = 0; i < mgr->driver_count; i++) {
        UDALIsolatedDriver *drv = &mgr->drivers[i];
        if (drv->driver_id == driver_id) {
            if (drv->quarantined || !drv->is_healthy) return false;
            if (!udal_iommu_check_dma(&drv->iommu, dma_addr, size)) {
                drv->iommu.dma_fault_detected = true;
                drv->iommu.dma_fault_count++;
                mgr->total_dma_blocks++;
                udal_isolate_and_restart_driver(mgr, driver_id);
                return false;
            }
            return (drv->handle_io ? drv->handle_io(payload, size) == 0 : true);
        }
    }
    return false;
}

void udal_isolate_and_restart_driver(UDALManager *mgr, int driver_id) {
    if (!mgr) return;
    for (size_t i = 0; i < mgr->driver_count; i++) {
        UDALIsolatedDriver *drv = &mgr->drivers[i];
        if (drv->driver_id == driver_id) {
            drv->is_healthy = false;
            drv->restart_count++;
            mgr->total_driver_restarts++;
            if (drv->restart_count > drv->max_restarts) {
                drv->quarantined = true;
                return;
            }
            drv->iommu.dma_fault_detected = false;
            drv->is_healthy = (drv->init ? (drv->init() == 0) : true);
            return;
        }
    }
}
