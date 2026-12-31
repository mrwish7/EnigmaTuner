#pragma once
#include "imgui.h"

struct App;

struct UiFonts {
	ImFont* body = nullptr;
	ImFont* mono = nullptr;
	ImFont* big = nullptr;
};

// The whole window: top bar, tune / signal column, Services / IP streams / DAB / Log tabs, status bar
void draw_ui(App& app, const UiFonts& fonts);
// Shown while the app closes and the receiver restores enigma2
void draw_closing(App& app);
// Select a tab on the next frame: Services, IP streams, DAB or Log
void ui_request_tab(const char* name);
