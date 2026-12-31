#include "ui/theme.h"

namespace theme {

void apply() {
	ImGuiStyle& s = ImGui::GetStyle();
	ImGui::StyleColorsDark(&s);

	s.WindowRounding = 6.f;
	s.ChildRounding = 4.f;
	s.FrameRounding = 2.f;
	s.PopupRounding = 4.f;
	s.GrabRounding = 2.f;
	s.TabRounding = 3.f;
	s.ScrollbarRounding = 4.f;
	s.WindowBorderSize = 1.f;
	s.ChildBorderSize = 1.f;
	s.FrameBorderSize = 1.f;
	s.TabBorderSize = 0.f;
	s.WindowPadding = ImVec2(8, 8);
	s.FramePadding = ImVec2(6, 3);
	s.ItemSpacing = ImVec2(8, 5);
	s.ItemInnerSpacing = ImVec2(5, 4);
	s.ScrollbarSize = 10.f;
	s.GrabMinSize = 8.f;
	s.SeparatorTextBorderSize = 1.f;
	s.SeparatorTextPadding = ImVec2(0, 3);

	ImVec4* c = s.Colors;
	auto g = [](int v, int a = 255) { return v4(v, v, v, a); };
	c[ImGuiCol_Text] = g(210);
	c[ImGuiCol_TextDisabled] = g(110);
	c[ImGuiCol_WindowBg] = g(27);
	c[ImGuiCol_ChildBg] = g(27);
	c[ImGuiCol_PopupBg] = g(24);
	c[ImGuiCol_Border] = g(60);
	c[ImGuiCol_BorderShadow] = g(0, 0);
	c[ImGuiCol_FrameBg] = g(10);
	c[ImGuiCol_FrameBgHovered] = g(30);
	c[ImGuiCol_FrameBgActive] = g(40);
	c[ImGuiCol_TitleBg] = g(20);
	c[ImGuiCol_TitleBgActive] = g(27);
	c[ImGuiCol_TitleBgCollapsed] = g(20);
	c[ImGuiCol_MenuBarBg] = g(22);
	c[ImGuiCol_ScrollbarBg] = g(20);
	c[ImGuiCol_ScrollbarGrab] = g(60);
	c[ImGuiCol_ScrollbarGrabHovered] = g(80);
	c[ImGuiCol_ScrollbarGrabActive] = g(100);
	c[ImGuiCol_CheckMark] = v4(140, 185, 255);
	c[ImGuiCol_SliderGrab] = g(110);
	c[ImGuiCol_SliderGrabActive] = v4(140, 185, 255);
	c[ImGuiCol_Button] = g(45);
	c[ImGuiCol_ButtonHovered] = g(62);
	c[ImGuiCol_ButtonActive] = g(80);
	c[ImGuiCol_Header] = v4(0, 92, 128, 140);
	c[ImGuiCol_HeaderHovered] = v4(0, 92, 128, 200);
	c[ImGuiCol_HeaderActive] = v4(0, 92, 128, 255);
	c[ImGuiCol_Separator] = g(55);
	c[ImGuiCol_SeparatorHovered] = g(90);
	c[ImGuiCol_SeparatorActive] = v4(140, 185, 255);
	c[ImGuiCol_ResizeGrip] = g(60, 80);
	c[ImGuiCol_ResizeGripHovered] = g(90, 160);
	c[ImGuiCol_ResizeGripActive] = v4(140, 185, 255);
	c[ImGuiCol_Tab] = g(32);
	c[ImGuiCol_TabHovered] = g(55);
	c[ImGuiCol_TabSelected] = v4(0, 92, 128);
	c[ImGuiCol_TabSelectedOverline] = v4(140, 185, 255);
	c[ImGuiCol_TabDimmed] = g(28);
	c[ImGuiCol_TabDimmedSelected] = g(45);
	c[ImGuiCol_PlotLines] = v4(86, 182, 236);
	c[ImGuiCol_PlotHistogram] = v4(86, 182, 236);
	c[ImGuiCol_TableHeaderBg] = g(32);
	c[ImGuiCol_TableBorderStrong] = g(60);
	c[ImGuiCol_TableBorderLight] = g(40);
	c[ImGuiCol_TableRowBg] = g(0, 0);
	c[ImGuiCol_TableRowBgAlt] = g(255, 6);
	c[ImGuiCol_TextSelectedBg] = v4(0, 92, 128, 160);
	c[ImGuiCol_NavCursor] = v4(140, 185, 255);
	c[ImGuiCol_ModalWindowDimBg] = g(0, 140);
}

} // namespace theme
