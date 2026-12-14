#import <Foundation/Foundation.h>
#include "h5frida_bridge.h"
#include "offsets.h"
#include <string.h>
#include <vector>
#include <string>

static const char *MOD = "YWP";

struct Patch { uint64_t off; const char *hex; };
struct Feature {
  const char *key;
  std::vector<Patch> on; // enable writes
};

static bool apply_list(const std::vector<Patch> &list, bool enable) {
  bool all = true;
  if (enable) {
    for (auto &p : list) {
      if (!h5f_active(MOD, p.off, p.hex)) all = false;
    }
  } else {
    for (auto &p : list) {
      if (!h5f_deactive(MOD, p.off, p.hex)) all = false;
    }
  }
  return all;
}

extern "C" bool ywp_apply_named(const char *name, bool enable) {
  if (!name) return false;
  if (!h5f_init()) return false;

  if (!strcmp(name, "onepan"))
    return apply_list({{ywp::off::HP, "49010A4B"}}, enable);
  if (!strcmp(name, "invincible"))
    return apply_list({{ywp::off::Invincible, "E0031FAA"}}, enable);
  if (!strcmp(name, "skill"))
    return apply_list({{ywp::off::Skill, "E103261E"}}, enable);
  if (!strcmp(name, "fever"))
    return apply_list({{ywp::off::Fever, "E8031F2A"}}, enable);
  if (!strcmp(name, "bonus"))
    return apply_list({{ywp::off::Bonus, "3F00086B"}}, enable);
  if (!strcmp(name, "nodrop"))
    return apply_list({{ywp::off::NoDrop, "00008052"}}, enable);
  if (!strcmp(name, "straight"))
    return apply_list({{ywp::off::Straight, "E203271E"}}, enable);
  if (!strcmp(name, "result_skip"))
    return apply_list({{ywp::off::ResultSkip, "1F040071"}}, enable);
  if (!strcmp(name, "speed3")) {
    // 3x: cave + jump (最新オフセット)
    uint32_t w = (0x1E601000u | (0x08u << 13) | 2u);
    char bhex[9];
    snprintf(bhex, sizeof(bhex), "%02X%02X%02X%02X",
             (w) & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff);
    // le hex string for ActiveCodePatch
    static char cave4[9];
    snprintf(cave4, sizeof(cave4), "%02X%02X%02X%02X",
             (w) & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff);
    return apply_list({
      {ywp::off::SpeedCave + 0x00, "0008611E"},
      {ywp::off::SpeedCave + 0x04, cave4},
      {ywp::off::SpeedCave + 0x08, "0008621E"},
      {ywp::off::SpeedCave + 0x0C, "872B1914"},
      {ywp::off::SpeedJump, "77D4E617"},
    }, enable);
  }
  return false;
}

extern "C" bool ywp_patch_init(void) { return h5f_init(); }
extern "C" const char *ywp_last_error(void) { return h5f_last_error(); }
