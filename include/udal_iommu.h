#ifndef UDAL_IOMMU_H
#define UDAL_IOMMU_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define UDAL_MAX_DRIVERS     16u
#define UDAL_MAX_IRQ_VECTORS 64u

typedef enum {
    UDAL_CLASS_DISPLAY = 0,
    UDAL_CLASS_STORAGE,
    UDAL_CLASS_NETWORK,
    UDAL_CLASS_AUDIO,
    UDAL_CLASS_INPUT
} UDALDeviceClass;

typedef enum {
    IRQ_TYPE_LEGACY = 0,
    IRQ_TYPE_MSI,
    IRQ_TYPE_MSIX
} UDALInterruptType;

typedef struct {
    uint16_t bus;
    uint8_t device;
    uint8_t function;
} UDALPcieBdf;

typedef struct {
    uint32_t domain_id;
    UDALPcieBdf bdf;
    uint64_t dma_allowed_base;
    uint64_t dma_allowed_size;
    bool dma_fault_detected;
    uint64_t dma_fault_count;
} UDALIommuDomain;

typedef struct {
    int driver_id;
    char name[48];
    UDALDeviceClass dclass;
    UDALIommuDomain iommu;
    bool is_healthy;
    bool quarantined;
    uint32_t restart_count;
    uint32_t max_restarts;
    int (*init)(void);
    int (*handle_io)(const void *data, size_t size);
} UDALIsolatedDriver;

typedef struct {
    uint8_t vector;
    UDALInterruptType type;
    int bound_driver_id;
    bool masked;
    bool realtime_priority;
    uint64_t trigger_count;
} UDALIrqDescriptor;

typedef struct {
    UDALIsolatedDriver drivers[UDAL_MAX_DRIVERS];
    size_t driver_count;
    UDALIrqDescriptor irq_table[UDAL_MAX_IRQ_VECTORS];
    size_t irq_count;
    uint64_t total_dma_blocks;
    uint64_t total_driver_restarts;
} UDALManager;

void udal_init(UDALManager *mgr);
bool udal_iommu_check_dma(const UDALIommuDomain *dom, uint64_t addr, size_t len);
int udal_register_isolated_driver(
    UDALManager *mgr,
    const char *name,
    UDALDeviceClass dclass,
    UDALPcieBdf bdf,
    uint64_t dma_base,
    uint64_t dma_size,
    int (*init_fn)(void),
    int (*io_fn)(const void *, size_t)
);
bool udal_bind_interrupt(UDALManager *mgr, uint8_t vector, UDALInterruptType type, int driver_id, bool rt_prio);
bool udal_handle_interrupt(UDALManager *mgr, uint8_t vector, const void *payload, size_t payload_sz);
bool udal_validate_and_io(UDALManager *mgr, int driver_id, uint64_t dma_addr, const void *payload, size_t size);
void udal_isolate_and_restart_driver(UDALManager *mgr, int driver_id);

#endif /* UDAL_IOMMU_H */
