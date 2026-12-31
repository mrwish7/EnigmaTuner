#include "ui/widgets.h"

#include "ui/theme.h"

#include <algorithm>
#include <cstdarg>
#include <cstdio>

namespace ui {

static ImU32 with_alpha(ImU32 c, float a) {
	ImVec4 v = ImGui::ColorConvertU32ToFloat4(c);
	v.w *= a;
	return ImGui::ColorConvertFloat4ToU32(v);
}

void card_header(const char* label, ImU32 color) {
	ImDrawList* dl = ImGui::GetWindowDrawList();
	ImVec2 p = ImGui::GetCursorScreenPos();
	float w = ImGui::GetContentRegionAvail().x;
	float h = ImGui::GetTextLineHeight() + 6;
	dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), with_alpha(color, 0.15f), 4.f, ImDrawFlags_RoundCornersTop);
	dl->AddLine(ImVec2(p.x, p.y + h), ImVec2(p.x + w, p.y + h), with_alpha(color, 0.35f));
	dl->AddText(ImVec2(p.x + 8, p.y + 3), color, label);
	ImGui::Dummy(ImVec2(w, h + 2));
}

void pill(const char* label, ImU32 color, bool on) {
	ImDrawList* dl = ImGui::GetWindowDrawList();
	ImVec2 ts = ImGui::CalcTextSize(label);
	ImVec2 p = ImGui::GetCursorScreenPos();
	ImVec2 sz(ts.x + 14, ts.y + 4);
	ImU32 fill = on ? with_alpha(color, 0.22f) : theme::rgb(32, 32, 32);
	ImU32 border = on ? with_alpha(color, 0.8f) : theme::rgb(55, 55, 55);
	ImU32 text = on ? color : theme::rgb(100, 100, 100);
	dl->AddRectFilled(p, ImVec2(p.x + sz.x, p.y + sz.y), fill, sz.y * 0.5f);
	dl->AddRect(p, ImVec2(p.x + sz.x, p.y + sz.y), border, sz.y * 0.5f);
	dl->AddText(ImVec2(p.x + 7, p.y + 2), text, label);
	ImGui::Dummy(sz);
}

void meter(float frac, ImU32 color, const char* overlay, float height) {
	frac = std::clamp(frac, 0.f, 1.f);
	ImDrawList* dl = ImGui::GetWindowDrawList();
	ImVec2 p = ImGui::GetCursorScreenPos();
	float w = ImGui::GetContentRegionAvail().x;
	float h = height > 0 ? height : ImGui::GetFrameHeight();
	dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), theme::EXTREME, 2.f);
	if (frac > 0) dl->AddRectFilled(p, ImVec2(p.x + w * frac, p.y + h), with_alpha(color, 0.55f), 2.f);
	dl->AddRect(p, ImVec2(p.x + w, p.y + h), theme::STROKE, 2.f);
	if (overlay) {
		ImVec2 ts = ImGui::CalcTextSize(overlay);
		dl->AddText(ImVec2(p.x + (w - ts.x) * 0.5f, p.y + (h - ts.y) * 0.5f), theme::rgb(230, 230, 230), overlay);
	}
	ImGui::Dummy(ImVec2(w, h));
}

void sparkline(const char* id, const std::vector<float>& v, float ymin, float ymax, ImU32 color, ImVec2 size) {
	ImDrawList* dl = ImGui::GetWindowDrawList();
	ImVec2 p = ImGui::GetCursorScreenPos();
	if (size.x <= 0) size.x = ImGui::GetContentRegionAvail().x;
	dl->AddRectFilled(p, ImVec2(p.x + size.x, p.y + size.y), theme::INSET, 2.f);
	for (int i = 1; i < 4; ++i) {
		float y = p.y + size.y * i / 4.f;
		dl->AddLine(ImVec2(p.x, y), ImVec2(p.x + size.x, y), theme::GRID);
	}
	if (v.size() >= 2 && ymax > ymin) {
		const size_t cap = 240;
		float dx = size.x / (float)(cap - 1);
		float x0 = p.x + size.x - dx * (float)(v.size() - 1);
		std::vector<ImVec2> pts;
		pts.reserve(v.size());
		for (size_t i = 0; i < v.size(); ++i) {
			float t = std::clamp((v[i] - ymin) / (ymax - ymin), 0.f, 1.f);
			pts.emplace_back(x0 + dx * (float)i, p.y + size.y - 1 - t * (size.y - 2));
		}
		dl->AddPolyline(pts.data(), (int)pts.size(), color, ImDrawFlags_None, 1.5f);
	}
	dl->AddRect(p, ImVec2(p.x + size.x, p.y + size.y), theme::STROKE, 2.f);
	ImGui::PushID(id);
	ImGui::Dummy(size);
	ImGui::PopID();
}

static void prop_v(const char* label, ImU32 color, const char* fmt, va_list ap) {
	ImGui::TableNextRow();
	ImGui::TableSetColumnIndex(0);
	ImGui::PushStyleColor(ImGuiCol_Text, theme::TEXT_DIM);
	ImGui::TextUnformatted(label);
	ImGui::PopStyleColor();
	ImGui::TableSetColumnIndex(1);
	char buf[512];
	vsnprintf(buf, sizeof(buf), fmt, ap);
	if (color) ImGui::PushStyleColor(ImGuiCol_Text, color);
	ImGui::TextUnformatted(buf);
	if (color) ImGui::PopStyleColor();
}

void prop(const char* label, const char* fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	prop_v(label, 0, fmt, ap);
	va_end(ap);
}

void prop_colored(const char* label, ImU32 color, const char* fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	prop_v(label, color, fmt, ap);
	va_end(ap);
}

void text_colored(ImU32 color, const char* fmt, ...) {
	char buf[512];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	ImGui::PushStyleColor(ImGuiCol_Text, color);
	ImGui::TextUnformatted(buf);
	ImGui::PopStyleColor();
}

void help_marker(const char* text) {
	ImGui::SameLine();
	ImGui::TextDisabled("(?)");
	if (ImGui::BeginItemTooltip()) {
		ImGui::PushTextWrapPos(ImGui::GetFontSize() * 30.0f);
		ImGui::TextUnformatted(text);
		ImGui::PopTextWrapPos();
		ImGui::EndTooltip();
	}
}

} // namespace ui
