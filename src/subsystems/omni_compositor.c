#include "omni_compositor.h"
#include <string.h>

void omni_compositor_init(OmniCompositor *comp) {
    if (!comp) return;
    memset(comp, 0, sizeof(*comp));
}

bool omni_compositor_submit_surface(
    OmniCompositor *comp,
    int pid,
    OmniPersonality personality,
    OmniSurfaceBridgeType bridge,
    uint64_t gpu_dmabuf_handle,
    uint32_t width,
    uint32_t height,
    uint32_t *out_surface_id
) {
    if (!comp || comp->surface_count >= OMNI_COMP_MAX_SURFACES) return false;
    if (gpu_dmabuf_handle == 0ULL || width == 0u || height == 0u || width > 16384u || height > 16384u) {
        return false;
    }

    uint32_t sid = 500u + (uint32_t)comp->surface_count;
    OmniCompositorSurface *s = &comp->surfaces[comp->surface_count++];
    memset(s, 0, sizeof(*s));
    s->surface_id = sid;
    s->pid = pid;
    s->personality = personality;
    s->bridge = bridge;
    s->gpu_dmabuf_handle = gpu_dmabuf_handle;
    s->width = width;
    s->height = height;
    s->zero_copy_active = true;
    s->focused = true;
    comp->focused_surface_id = sid;

    if (out_surface_id) *out_surface_id = sid;
    return true;
}
