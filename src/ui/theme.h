#pragma once
#include "imgui.h"

// Palette modelled on egui's dark visuals (as used by DecSAT) plus semantic status colours.
namespace theme {
constexpr ImU32 rgb(int r, int g, int b, int a = 255) { return IM_COL32(r, g, b, a); }
inline ImVec4 v4(int r, int g, int b, int a = 255) { return ImVec4(r / 255.f, g / 255.f, b / 255.f, a / 255.f); }

constexpr ImU32 PANEL = rgb(27, 27, 27);       // #1B1B1B
constexpr ImU32 EXTREME = rgb(10, 10, 10);     // #0A0A0A
constexpr ImU32 INSET = rgb(18, 18, 18);       // plot inset background
constexpr ImU32 STROKE = rgb(60, 60, 60);
constexpr ImU32 GRID = rgb(48, 48, 48);
constexpr ImU32 AXIS = rgb(76, 76, 76);
constexpr ImU32 TEXT_DIM = rgb(140, 140, 140);
constexpr ImU32 GOOD = rgb(110, 220, 110);     // #6EDC6E
constexpr ImU32 WARN = rgb(240, 200, 80);      // #F0C850
constexpr ImU32 BAD = rgb(230, 110, 110);      // #E66E6E
constexpr ImU32 ACCENT = rgb(140, 185, 255);   // #8CB9FF
constexpr ImU32 SELECTION = rgb(0, 92, 128);   // #005C80
constexpr ImU32 LINK = rgb(90, 170, 255);      // #5AAAFF
constexpr ImU32 TRACE = rgb(86, 182, 236);     // #56B6EC
constexpr ImU32 TRACE_LOCK = rgb(98, 200, 140);
constexpr ImU32 MARKER = rgb(232, 176, 72);
constexpr ImU32 DOT = rgb(120, 200, 255);      // constellation dots #78C8FF
constexpr ImU32 GREEN_FILL = rgb(31, 74, 38);

void apply();
} // namespace theme
