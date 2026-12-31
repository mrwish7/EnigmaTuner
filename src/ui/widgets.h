#pragma once
#include <string>
#include <vector>

#include "imgui.h"

namespace ui {
// Section header bar with a tinted background (DecSAT card header style)
void card_header(const char* label, ImU32 color);
// Small rounded status pill
void pill(const char* label, ImU32 color, bool on);
// Horizontal meter bar with text overlay
void meter(float frac, ImU32 color, const char* overlay, float height = 0);
// Tiny line chart with fixed y range
void sparkline(const char* id, const std::vector<float>& v, float ymin, float ymax, ImU32 color, ImVec2 size);
// Label / value row helpers for two-column property tables
void prop(const char* label, const char* fmt, ...) IM_FMTARGS(2);
void prop_colored(const char* label, ImU32 color, const char* fmt, ...) IM_FMTARGS(3);
void text_colored(ImU32 color, const char* fmt, ...) IM_FMTARGS(2);
void help_marker(const char* text);
// Combo over a list of (label, value) pairs; returns true if changed
template <typename ChoiceVec>
bool choice_combo(const char* label, int* value, const ChoiceVec& choices) {
	int idx = 0;
	for (size_t i = 0; i < choices.size(); ++i)
		if (choices[i].value == *value) idx = (int)i;
	bool changed = false;
	if (ImGui::BeginCombo(label, choices[idx].label)) {
		for (size_t i = 0; i < choices.size(); ++i) {
			bool sel = (int)i == idx;
			if (ImGui::Selectable(choices[i].label, sel)) {
				*value = choices[i].value;
				changed = true;
			}
			if (sel) ImGui::SetItemDefaultFocus();
		}
		ImGui::EndCombo();
	}
	return changed;
}
} // namespace ui
