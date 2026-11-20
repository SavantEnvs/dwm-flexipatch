/* fakex.h — the harness side of fakex.c (the in-process X server stand-in). */
#ifndef FAKEX_H
#define FAKEX_H
#include <stddef.h>
#include <stdint.h>
/* Arm the fake X server with one input; XOpenDisplay decodes its header. */
void fakex_begin(const uint8_t *data, size_t size);
/* Drop every window, property and atom the input created. */
void fakex_end(void);
/* IPC_PATCH builds: dwm's IPC socket path; enables the eventfd connection + IPC client ops. */
void fakex_ipc(const char *path);
/* XRESOURCES_PATCH builds: read a RESOURCE_MANAGER string from the input header. */
void fakex_xrm(void);
#endif
