#ifndef OMNI_COMPOSITOR_H
#define OMNI_COMPOSITOR_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omni_types.h"

#define OMNI_COMP_MAX_SURFACES 32u

typedef enum {
    BRIDGE_WAYLAND_X11 = 1,
    BRIDGE_GDI_DIRECTX,
    BRIDGE_CORE_ANIMATION,
    BRIDGE_SURFACE_FLINGER
} OmniSurfaceBridgeType;

typedef struct {
    uint32_t surface_id;
    int pid;
    OmniPersonality personality;
    OmniSurfaceBridgeType bridge;
    uint64_t gpu_dmabuf_handle;
    uint32_t width;
    uint32_t height;
    bool zero_copy_active;
    bool focused;
} OmniCompositorSurface;

typedef struct {
    OmniCompositorSurface surfaces[OMNI_COMP_MAX_SURFACES];
    size_t surface_count;
    uint32_t focused_surface_id;
} OmniCompositor;

void omni_compositor_init(OmniCompositor *comp);
bool omni_compositor_submit_surface(
    OmniCompositor *comp,
    int pid,
    OmniPersonality personality,
    OmniSurfaceBridgeType bridge,
    uint64_t gpu_dmabuf_handle,
    uint32_t width,
    uint32_t height,
    uint32_t *out_surface_id
);

#endif /* OMNI_COMPOSITOR_H */
