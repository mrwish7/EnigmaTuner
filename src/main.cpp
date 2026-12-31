// EnigmaTuner: tune an Enigma2 receiver over SSH with raw parameters, list what the mux carries,
// forward MPE IP streams to the local network and convert ETI-NA DAB feeds to EDI.
#include <SDL.h>
#include <SDL_opengl.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <string>
#include <sys/stat.h>
#include <vector>

#include "app/app.h"
#include "imgui.h"
#include "imgui_impl_opengl3.h"
#include "imgui_impl_sdl2.h"
#include "net/sock.h"
#include "ui/panels.h"
#include "ui/theme.h"

static Uint32 g_wake_event = (Uint32)-1;

static bool file_exists(const std::string& p) {
	struct stat st {};
	return stat(p.c_str(), &st) == 0;
}

static ImFont* load_font(const std::vector<std::string>& paths, float size, const ImFontConfig* cfg = nullptr) {
	for (auto& p : paths)
		if (file_exists(p)) return ImGui::GetIO().Fonts->AddFontFromFileTTF(p.c_str(), size, cfg);
	return nullptr;
}

#ifdef _WIN32
static std::string win_font(const char* file) {
	const char* w = getenv("WINDIR");
	return std::string(w && *w ? w : "C:/Windows") + "/Fonts/" + file;
}
static const std::vector<std::string> kBodyFonts = {win_font("segoeui.ttf"), win_font("arial.ttf")};
static const std::vector<std::string> kBoldFonts = {win_font("segoeuib.ttf"), win_font("segoeui.ttf")};
static const std::vector<std::string> kSymbolFonts = {win_font("seguisym.ttf"), win_font("segoeui.ttf")};
static const std::vector<std::string> kMonoFonts = {win_font("consola.ttf"), win_font("cour.ttf")};
#else
static const std::vector<std::string> kBodyFonts = {"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"};
static const std::vector<std::string> kBoldFonts = {"/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"};
static const std::vector<std::string> kSymbolFonts = {"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"};
static const std::vector<std::string> kMonoFonts = {"/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"};
#endif

int run_cli(int argc, char** argv); // cli.cpp

int main(int argc, char** argv) {
#ifdef SDL_MAIN_HANDLED
	SDL_SetMainReady();
#endif
	net::init();
	if (int rc = run_cli(argc, argv); rc >= 0) return rc;
#ifdef _WIN32
	SDL_SetHint("SDL_WINDOWS_DPI_AWARENESS", "permonitorv2");
	SDL_SetHint("SDL_WINDOWS_DPI_SCALING", "1");
	// window / taskbar icon from the exe's resources (assets/EnigmaTuner.rc)
	SDL_SetHint(SDL_HINT_WINDOWS_INTRESOURCE_ICON, "1");
	SDL_SetHint(SDL_HINT_WINDOWS_INTRESOURCE_ICON_SMALL, "1");
#endif
	if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_TIMER | SDL_INIT_EVENTS) != 0) {
		fprintf(stderr, "SDL_Init: %s\n", SDL_GetError());
		return 1;
	}
	SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
	SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 0);
	SDL_GL_SetAttribute(SDL_GL_DOUBLEBUFFER, 1);
	SDL_GL_SetAttribute(SDL_GL_DEPTH_SIZE, 0);
	SDL_GL_SetAttribute(SDL_GL_STENCIL_SIZE, 0);
	int win_w = 1500, win_h = 900;
	SDL_Rect usable;
	if (SDL_GetDisplayUsableBounds(0, &usable) == 0 && usable.w > 0 && usable.h > 0) {
		win_w = std::min(win_w, usable.w - 40);
		win_h = std::min(win_h, usable.h - 60);
	}
	SDL_Window* window = SDL_CreateWindow("EnigmaTuner " ENIGMATUNER_VERSION, SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED, win_w, win_h,
	                                      SDL_WINDOW_OPENGL | SDL_WINDOW_RESIZABLE | SDL_WINDOW_ALLOW_HIGHDPI);
	if (!window) {
		fprintf(stderr, "SDL_CreateWindow: %s\n", SDL_GetError());
		return 1;
	}
	SDL_SetWindowMinimumSize(window, std::min(1000, win_w), std::min(600, win_h));
	SDL_GLContext gl_ctx = SDL_GL_CreateContext(window);
	if (!gl_ctx) {
		fprintf(stderr, "SDL_GL_CreateContext: %s\n", SDL_GetError());
		return 1;
	}
	SDL_GL_MakeCurrent(window, gl_ctx);
	SDL_GL_SetSwapInterval(1);
	g_wake_event = SDL_RegisterEvents(1);

	IMGUI_CHECKVERSION();
	ImGui::CreateContext();
	ImGuiIO& io = ImGui::GetIO();
	io.IniFilename = nullptr;
	io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
	theme::apply();
	ImGui::GetStyle().FramePadding = ImVec2(8, 5);
	ImGui::GetStyle().ItemSpacing = ImVec2(8, 6);

	const float body = 18.f;
	UiFonts fonts;
	fonts.body = load_font(kBodyFonts, body);
	if (!fonts.body) fonts.body = io.Fonts->AddFontDefault();
	{
		ImFontConfig cfg;
		cfg.MergeMode = true;
		load_font(kSymbolFonts, body, &cfg);
	}
	fonts.mono = load_font(kMonoFonts, body - 1);
	fonts.big = load_font(kBoldFonts, 24.f);
	io.FontDefault = fonts.body;

	ImGui_ImplSDL2_InitForOpenGL(window, gl_ctx);
	ImGui_ImplOpenGL3_Init("#version 130");

	App app;
	app.wake = [] {
		SDL_Event ev {};
		ev.type = g_wake_event;
		SDL_PushEvent(&ev);
	};
	app.init();
	// Debug / automation: ENIGMATUNER_AUTOTUNE=1 connects and tunes the saved transponder,
	// ENIGMATUNER_TAB=<name> opens that tab
	bool autotune = getenv("ENIGMATUNER_AUTOTUNE") != nullptr;
	if (autotune) app.connect();
	if (const char* t = getenv("ENIGMATUNER_TAB")) ui_request_tab(t);
	// ENIGMATUNER_AUTOETI=1 converts every ETI feed found to EDI
	bool autoeti = getenv("ENIGMATUNER_AUTOETI") != nullptr;

	bool running = true, closing = false;
	auto close_started = std::chrono::steady_clock::now();
	while (running) {
		bool live = app.rx.active() || closing;
		SDL_Event ev;
		bool got = live ? SDL_WaitEventTimeout(&ev, 100) : SDL_WaitEventTimeout(&ev, 250);
		while (got) {
			if (ev.type != g_wake_event) ImGui_ImplSDL2_ProcessEvent(&ev);
			bool quit = ev.type == SDL_QUIT || (ev.type == SDL_WINDOWEVENT && ev.window.event == SDL_WINDOWEVENT_CLOSE &&
			                                    ev.window.windowID == SDL_GetWindowID(window));
			if (quit && !closing) {
				if (app.rx.active()) {
					// let the helper release the tuner and restart enigma2 before we go
					app.disconnect();
					closing = true;
					close_started = std::chrono::steady_clock::now();
				} else
					running = false;
			}
			got = SDL_PollEvent(&ev);
		}
		if (closing && (!app.rx.active() || std::chrono::steady_clock::now() - close_started > std::chrono::seconds(8)))
			running = false;
		if (!closing) app.update();
		if (autoeti && app.box.phase == BoxPhase::Locked) {
			MuxView v = app.mux.view();
			for (auto& s : v.services)
				for (auto& c : s.comps)
					if (is_eti(c.info.content) && !c.eti) app.start_eti(c.es.pid, c.info.eti_offset);
		}
		if (autotune && app.box.phase == BoxPhase::Ready) {
			app.tune(app.cfg.tune);
			autotune = false;
		}

		ImGui_ImplOpenGL3_NewFrame();
		ImGui_ImplSDL2_NewFrame();
		ImGui::NewFrame();
		const ImGuiViewport* vp = ImGui::GetMainViewport();
		ImGui::SetNextWindowPos(vp->WorkPos);
		ImGui::SetNextWindowSize(vp->WorkSize);
		ImGuiWindowFlags wf = ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings |
		                      ImGuiWindowFlags_NoBringToFrontOnFocus;
		ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.f);
		ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12, 10));
		ImGui::Begin("##main", nullptr, wf);
		ImGui::PopStyleVar(2);
		if (closing) draw_closing(app);
		else draw_ui(app, fonts);
		ImGui::End();

		ImGui::Render();
		int fbw, fbh;
		SDL_GL_GetDrawableSize(window, &fbw, &fbh);
		glViewport(0, 0, fbw, fbh);
		glClearColor(0.106f, 0.106f, 0.106f, 1.f);
		glClear(GL_COLOR_BUFFER_BIT);
		ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
		SDL_GL_SwapWindow(window);
	}
	app.cfg.save();

	ImGui_ImplOpenGL3_Shutdown();
	ImGui_ImplSDL2_Shutdown();
	ImGui::DestroyContext();
	SDL_GL_DeleteContext(gl_ctx);
	SDL_DestroyWindow(window);
	SDL_Quit();
	return 0;
}
