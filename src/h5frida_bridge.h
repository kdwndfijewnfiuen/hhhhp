#pragma once
#include <stdint.h>
#include <stdbool.h>
#ifdef __cplusplus
extern "C" {
#endif
bool h5f_init(void);
const char *h5f_last_error(void);
bool h5f_active(const char *module, uint64_t offset, const char *hex);
bool h5f_deactive(const char *module, uint64_t offset, const char *hex);
#ifdef __cplusplus
}
#endif
