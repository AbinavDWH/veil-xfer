/*
 * Veil-Xfer — Encrypted File Sharing over Tor
 * Copyright (C) 2026  Abinav
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include "gui.h"
#include "gui_css.h"
#include "gui_primitives.h"
#include "gui_widgets.h"
#include "gui_drawer.h"
#include "gui_helpers.h"
#include "gui_page_share.h"
#include "gui_page_recv.h"
#include "gui_page_send.h"
#include "gui_page_vault.h"
#include "gui_page_server.h"
#include "gui_page_p2p.h"
#include "gui_page_advanced.h"
#include "server.h"
#include "p2p.h"
#include "tor.h"

#include <math.h>

#define SIDEBAR_EXPANDED_DEFAULT 200
#define SIDEBAR_COLLAPSED_WIDTH   64
#define SIDEBAR_MIN_DRAG         180
#define SIDEBAR_MAX_DRAG         260
#define SIDEBAR_SNAP_THRESHOLD   120
#define SIDEBAR_LEFT_MARGIN       10
#define SIDEBAR_TOP_MARGIN         6

/* Width animation state (180ms cubic ease-out, disabled during drag) */
static guint  width_tick_id = 0;
static gint64 width_anim_start_us = 0;
static double width_anim_from = SIDEBAR_EXPANDED_DEFAULT;
static double width_anim_to   = SIDEBAR_EXPANDED_DEFAULT;

/* Chevron rotation animation (0° left <-> 180° right, 160ms ease-out) */
static double chevron_angle      = 0.0;
static double chevron_from       = 0.0;
static double chevron_to         = 0.0;
static gint64 chevron_start_us   = 0;
static guint  chevron_tick_id    = 0;

/* Drag-resize handle state */
static gboolean resize_hover  = FALSE;
static gboolean resize_active = FALSE;
static double   resize_start_x = 0.0;
static int      resize_start_w = SIDEBAR_EXPANDED_DEFAULT;

static double ease_out_cubic(double t)
{
    if (t <= 0.0) return 0.0;
    if (t >= 1.0) return 1.0;
    double inv = 1.0 - t;
    return 1.0 - inv * inv * inv;
}

/* ── Position seam overlays locked to sidebar right border ─── */

static void sync_seam_positions(int width)
{
    int seam_x = SIDEBAR_LEFT_MARGIN + width;
    if (app.sidebar && gtk_widget_get_realized(app.sidebar)) {
        GtkAllocation sa;
        gtk_widget_get_allocation(app.sidebar, &sa);
        if (sa.width > 0)
            seam_x = sa.x + sa.width;
    }

    if (app.sidebar_resize_wrap) {
        gtk_widget_set_margin_start(app.sidebar_resize_wrap, seam_x - 4);
    }
    if (app.sidebar_seam_wrap) {
        /* 40x40 hit slop centered on exact rendered right border seam */
        gtk_widget_set_margin_start(app.sidebar_seam_wrap, seam_x - 20);
        gtk_widget_set_margin_top(app.sidebar_seam_wrap,
                                  SIDEBAR_TOP_MARGIN + 20 - 8);
    }
}

static guint seam_sync_idle = 0;

static gboolean sync_seam_idle_cb(gpointer u)
{
    (void)u;
    seam_sync_idle = 0;
    sync_seam_positions(app.sidebar_width);
    return G_SOURCE_REMOVE;
}

static void on_sidebar_size_alloc(GtkWidget *w, GtkAllocation *alloc, gpointer u)
{
    (void)w; (void)u;
    if (alloc && alloc->width > 0 && !seam_sync_idle)
        seam_sync_idle = g_idle_add(sync_seam_idle_cb, NULL);
}

static void apply_sidebar_collapsed_layout(gboolean collapsed)
{
    gboolean exp = !collapsed;

    if (app.sidebar_brand_box) {
        GtkStyleContext *bsc =
            gtk_widget_get_style_context(app.sidebar_brand_box);
        gtk_style_context_remove_class(bsc, "sidebar-brand");
        gtk_style_context_remove_class(bsc, "sidebar-brand-collapsed");
        gtk_style_context_add_class(bsc,
            exp ? "sidebar-brand" : "sidebar-brand-collapsed");
        gtk_widget_set_halign(app.sidebar_brand_box,
            exp ? GTK_ALIGN_FILL : GTK_ALIGN_CENTER);
    }
    if (app.sidebar_brand_text_box)
        gtk_widget_set_visible(app.sidebar_brand_text_box, exp);

    for (int i = 0; i < 3; i++) {
        if (app.sidebar_section_labels[i])
            gtk_widget_set_visible(app.sidebar_section_labels[i], exp);
    }
    for (int i = 0; i < 2; i++) {
        if (app.sidebar_group_seps[i])
            gtk_widget_set_visible(app.sidebar_group_seps[i], collapsed);
    }

    for (int i = 0; i < 7; i++) {
        if (app.sidebar_nav_labels[i])
            gtk_widget_set_visible(app.sidebar_nav_labels[i], exp);
        if (app.sidebar_nav_pills[i])
            gtk_widget_set_visible(app.sidebar_nav_pills[i], exp);
        if (app.mode_btns[i]) {
            GtkWidget *bb = gtk_bin_get_child(GTK_BIN(app.mode_btns[i]));
            if (bb)
                gtk_widget_set_halign(bb,
                    exp ? GTK_ALIGN_FILL : GTK_ALIGN_CENTER);
            GtkStyleContext *msc =
                gtk_widget_get_style_context(app.mode_btns[i]);
            if (collapsed) {
                gtk_style_context_add_class(msc, "sidebar-nav-collapsed");
                gtk_widget_set_size_request(app.mode_btns[i], 40, 40);
            } else {
                gtk_style_context_remove_class(msc, "sidebar-nav-collapsed");
                gtk_widget_set_size_request(app.mode_btns[i], -1, -1);
            }
        }
    }

    if (app.sidebar_logs_lbl)
        gtk_widget_set_visible(app.sidebar_logs_lbl, exp);
    if (app.sidebar_logs_metric)
        gtk_widget_set_visible(app.sidebar_logs_metric, exp);
    if (app.sidebar_logs_icon)
        gtk_widget_set_halign(app.sidebar_logs_icon,
            exp ? GTK_ALIGN_START : GTK_ALIGN_CENTER);
    if (app.sidebar_logs_btn) {
        GtkWidget *lg_hb = gtk_bin_get_child(GTK_BIN(app.sidebar_logs_btn));
        if (lg_hb)
            gtk_widget_set_halign(lg_hb,
                exp ? GTK_ALIGN_FILL : GTK_ALIGN_CENTER);
        GtkStyleContext *lsc =
            gtk_widget_get_style_context(app.sidebar_logs_btn);
        if (collapsed) {
            gtk_style_context_add_class(lsc, "sidebar-logs-collapsed");
            gtk_widget_set_size_request(app.sidebar_logs_btn, 40, 40);
        } else {
            gtk_style_context_remove_class(lsc, "sidebar-logs-collapsed");
            gtk_widget_set_size_request(app.sidebar_logs_btn, -1, 38);
        }
    }
}

static void set_sidebar_width_immediate(int w)
{
    if (w < SIDEBAR_COLLAPSED_WIDTH) w = SIDEBAR_COLLAPSED_WIDTH;
    app.sidebar_width = w;
    gtk_widget_set_size_request(app.sidebar, w, -1);
    sync_seam_positions(w);
}

/* ── Chevron Cairo Drawing + 160ms Rotation ────────────────── */

static gboolean chevron_draw(GtkWidget *w, cairo_t *cr, gpointer data)
{
    (void)data;
    int aw = gtk_widget_get_allocated_width(w);
    int ah = gtk_widget_get_allocated_height(w);
    double cx = aw / 2.0;
    double cy = ah / 2.0;

    cairo_save(cr);
    cairo_translate(cr, cx, cy);
    cairo_rotate(cr, chevron_angle * G_PI / 180.0);

    cairo_set_source_rgb(cr, 0x4B / 255.0, 0x55 / 255.0, 0x63 / 255.0);
    cairo_set_line_width(cr, 1.6);
    cairo_set_line_cap(cr, CAIRO_LINE_CAP_ROUND);
    cairo_set_line_join(cr, CAIRO_LINE_JOIN_ROUND);

    /* Crisp left-pointing chevron ‹ (rotates 180° to › when collapsed) */
    cairo_move_to(cr, 2.2, -3.8);
    cairo_line_to(cr, -1.8, 0.0);
    cairo_line_to(cr, 2.2, 3.8);
    cairo_stroke(cr);
    cairo_restore(cr);
    return FALSE;
}

static gboolean chevron_tick(GtkWidget *w, GdkFrameClock *clk, gpointer data)
{
    (void)data;
    gint64 now = gdk_frame_clock_get_frame_time(clk);
    if (chevron_start_us == 0) chevron_start_us = now;
    double elapsed_ms = (double)(now - chevron_start_us) / 1000.0;
    double t = elapsed_ms / 160.0;
    if (t >= 1.0) {
        chevron_angle = chevron_to;
        chevron_tick_id = 0;
        gtk_widget_queue_draw(w);
        return G_SOURCE_REMOVE;
    }
    chevron_angle = chevron_from + (chevron_to - chevron_from) * ease_out_cubic(t);
    gtk_widget_queue_draw(w);
    return G_SOURCE_CONTINUE;
}

static void animate_chevron_to(double target_deg)
{
    if (!app.sidebar_chevron_da) return;
    if (!vx_animations_enabled() || !gtk_widget_get_realized(app.sidebar_chevron_da)) {
        if (chevron_tick_id) {
            gtk_widget_remove_tick_callback(app.sidebar_chevron_da, chevron_tick_id);
            chevron_tick_id = 0;
        }
        chevron_angle = target_deg;
        gtk_widget_queue_draw(app.sidebar_chevron_da);
        return;
    }
    chevron_from = chevron_angle;
    chevron_to = target_deg;
    chevron_start_us = 0;
    if (!chevron_tick_id)
        chevron_tick_id = gtk_widget_add_tick_callback(
            app.sidebar_chevron_da, chevron_tick, NULL, NULL);
}

/* ── Width Toggle Animation (180ms cubic ease-out) ─────────── */

static gboolean width_tick(GtkWidget *w, GdkFrameClock *clk, gpointer data)
{
    (void)data;
    gint64 now = gdk_frame_clock_get_frame_time(clk);
    if (width_anim_start_us == 0) width_anim_start_us = now;
    double elapsed_ms = (double)(now - width_anim_start_us) / 1000.0;
    double t = elapsed_ms / 180.0;
    if (t >= 1.0) {
        width_tick_id = 0;
        set_sidebar_width_immediate((int)(width_anim_to + 0.5));
        apply_sidebar_collapsed_layout(app.sidebar_expanded == 0);
        return G_SOURCE_REMOVE;
    }
    double cur = width_anim_from + (width_anim_to - width_anim_from) * ease_out_cubic(t);
    set_sidebar_width_immediate((int)(cur + 0.5));
    return G_SOURCE_CONTINUE;
}

static void animate_sidebar_to(int target_w, gboolean expand)
{
    app.sidebar_expanded = expand ? 1 : 0;
    if (!expand)
        apply_sidebar_collapsed_layout(TRUE);

    animate_chevron_to(expand ? 0.0 : 180.0);

    if (!vx_animations_enabled() || !gtk_widget_get_realized(app.sidebar)) {
        if (width_tick_id) {
            gtk_widget_remove_tick_callback(app.sidebar, width_tick_id);
            width_tick_id = 0;
        }
        set_sidebar_width_immediate(target_w);
        apply_sidebar_collapsed_layout(!expand);
        return;
    }

    width_anim_from = (double)app.sidebar_width;
    width_anim_to   = (double)target_w;
    width_anim_start_us = 0;
    if (!width_tick_id)
        width_tick_id = gtk_widget_add_tick_callback(
            app.sidebar, width_tick, NULL, NULL);
}

static gint64 last_toggle_us = 0;

static void on_toggle_sidebar(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    gint64 now = g_get_monotonic_time();
    if (now - last_toggle_us < 120000) return; /* Prevent button + hit-slop double-toggle */
    last_toggle_us = now;

    if (app.sidebar_expanded) {
        app.sidebar_last_expanded_width = app.sidebar_width;
        animate_sidebar_to(SIDEBAR_COLLAPSED_WIDTH, FALSE);
    } else {
        int restore = app.sidebar_last_expanded_width;
        if (restore < SIDEBAR_MIN_DRAG || restore > SIDEBAR_MAX_DRAG)
            restore = SIDEBAR_EXPANDED_DEFAULT;
        animate_sidebar_to(restore, TRUE);
    }
}

/* ── Invisible Hit-Slop Click Handler (40x40 around 24x24) ─── */

static gboolean on_seam_wrap_click(GtkWidget *w, GdkEventButton *ev, gpointer u)
{
    (void)w; (void)u;
    if (ev->button == 1 && ev->type == GDK_BUTTON_PRESS) {
        on_toggle_sidebar(NULL, NULL);
        return TRUE;
    }
    return FALSE;
}

/* ── Transparent 8px Drag-Resize Handle on Right Seam ──────── */

static gboolean resize_handle_draw(GtkWidget *w, cairo_t *cr, gpointer data)
{
    (void)data;
    if (!resize_hover && !resize_active) return FALSE;
    int aw = gtk_widget_get_allocated_width(w);
    int ah = gtk_widget_get_allocated_height(w);
    double x = (aw / 2.0) - 1.0;

    /* Crisp 2px #CBD5E1 accent line ONLY on hover/active drag */
    cairo_set_source_rgb(cr, 0xCB / 255.0, 0xD5 / 255.0, 0xE1 / 255.0);
    cairo_rectangle(cr, x, 14.0, 2.0, (double)ah - 28.0);
    cairo_fill(cr);
    return FALSE;
}

static gboolean resize_on_enter(GtkWidget *w, GdkEventCrossing *ev, gpointer d)
{
    (void)ev; (void)d;
    resize_hover = TRUE;
    GdkWindow *gw = gtk_widget_get_window(w);
    if (gw) {
        GdkDisplay *disp = gdk_window_get_display(gw);
        GdkCursor *cur = gdk_cursor_new_from_name(disp, "col-resize");
        if (cur) {
            gdk_window_set_cursor(gw, cur);
            g_object_unref(cur);
        }
    }
    gtk_widget_queue_draw(w);
    return FALSE;
}

static gboolean resize_on_leave(GtkWidget *w, GdkEventCrossing *ev, gpointer d)
{
    (void)ev; (void)d;
    resize_hover = FALSE;
    if (!resize_active) {
        GdkWindow *gw = gtk_widget_get_window(w);
        if (gw) gdk_window_set_cursor(gw, NULL);
    }
    gtk_widget_queue_draw(w);
    return FALSE;
}

static gboolean resize_on_press(GtkWidget *w, GdkEventButton *ev, gpointer d)
{
    (void)d;
    if (ev->button != 1) return FALSE;
    resize_active = TRUE;
    resize_start_x = ev->x_root;
    resize_start_w = app.sidebar_width;
    if (width_tick_id) {
        gtk_widget_remove_tick_callback(app.sidebar, width_tick_id);
        width_tick_id = 0;
    }
    gtk_grab_add(w);
    gtk_widget_queue_draw(w);
    return TRUE;
}

static gboolean resize_on_motion(GtkWidget *w, GdkEventMotion *ev, gpointer d)
{
    (void)w; (void)d;
    if (!resize_active) return FALSE;
    int target = resize_start_w + (int)(ev->x_root - resize_start_x);

    if (target < SIDEBAR_SNAP_THRESHOLD) {
        if (app.sidebar_expanded) {
            app.sidebar_expanded = 0;
            apply_sidebar_collapsed_layout(TRUE);
            animate_chevron_to(180.0);
        }
        set_sidebar_width_immediate(SIDEBAR_COLLAPSED_WIDTH);
    } else {
        if (target < SIDEBAR_MIN_DRAG) target = SIDEBAR_MIN_DRAG;
        if (target > SIDEBAR_MAX_DRAG) target = SIDEBAR_MAX_DRAG;
        if (!app.sidebar_expanded) {
            app.sidebar_expanded = 1;
            apply_sidebar_collapsed_layout(FALSE);
            animate_chevron_to(0.0);
        }
        app.sidebar_last_expanded_width = target;
        set_sidebar_width_immediate(target);
    }
    return TRUE;
}

static gboolean resize_on_release(GtkWidget *w, GdkEventButton *ev, gpointer d)
{
    (void)ev; (void)d;
    if (!resize_active) return FALSE;
    resize_active = FALSE;
    gtk_grab_remove(w);
    if (!resize_hover) {
        GdkWindow *gw = gtk_widget_get_window(w);
        if (gw) gdk_window_set_cursor(gw, NULL);
    }
    gtk_widget_queue_draw(w);
    return TRUE;
}

/* ── Mode switching ────────────────────────────────────────── */

void gui_switch_mode(int mode)
{
    if (mode < 0 || mode >= 7) return;
    app.current_mode = mode;

    const char *pages[] = {
        "share", "recv", "send", "vault",
        "server", "p2p", "advanced"
    };

    for (int i = 0; i < 7; i++) {
        GtkStyleContext *sc =
            gtk_widget_get_style_context(app.mode_btns[i]);
        gtk_style_context_remove_class(sc, "sidebar-nav-active");
        gtk_style_context_remove_class(sc, "sidebar-nav-btn");
        gtk_style_context_add_class(sc,
            i == mode ? "sidebar-nav-active" : "sidebar-nav-btn");

        if (app.sidebar_nav_pills[i]) {
            GtkStyleContext *psc =
                gtk_widget_get_style_context(app.sidebar_nav_pills[i]);
            if (i == mode)
                gtk_style_context_add_class(psc, "vx-nav-pill-active");
            else
                gtk_style_context_remove_class(psc, "vx-nav-pill-active");
        }
    }

    gtk_stack_set_visible_child_name(
        GTK_STACK(app.main_stack), pages[mode]);
    gui_drawer_sync_mode(mode);
}

/* ── Global Keyboard Shortcuts (Ctrl/Cmd+1..7, Ctrl/Cmd+L) ─── */

static gboolean on_window_key_press(GtkWidget *w, GdkEventKey *ev, gpointer u)
{
    (void)w; (void)u;
    guint mods = ev->state & gtk_accelerator_get_default_mod_mask();
    gboolean cmd = (mods & (GDK_CONTROL_MASK | GDK_SUPER_MASK)) != 0;
    if (!cmd) return FALSE;

    if (ev->keyval >= GDK_KEY_1 && ev->keyval <= GDK_KEY_7) {
        gui_switch_mode((int)(ev->keyval - GDK_KEY_1));
        return TRUE;
    }
    if (ev->keyval == GDK_KEY_l || ev->keyval == GDK_KEY_L) {
        if (!app.drawer_expanded)
            gui_drawer_select_tab(2);
        else
            gui_drawer_set_expanded(FALSE);
        return TRUE;
    }
    return FALSE;
}

static void on_logs_anchor_clicked(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    if (!app.drawer_expanded)
        gui_drawer_select_tab(2);
    else
        gui_drawer_set_expanded(FALSE);
}

static void on_mode_btn(GtkButton *b, gpointer u)
{
    (void)b;
    gui_switch_mode(GPOINTER_TO_INT(u));
}

static void on_quit(GtkWidget *w, gpointer u)
{
    (void)w; (void)u;
    if (seam_sync_idle) {
        g_source_remove(seam_sync_idle);
        seam_sync_idle = 0;
    }
    if (width_tick_id && app.sidebar) {
        gtk_widget_remove_tick_callback(app.sidebar, width_tick_id);
        width_tick_id = 0;
    }
    if (chevron_tick_id && app.sidebar_chevron_da) {
        gtk_widget_remove_tick_callback(app.sidebar_chevron_da, chevron_tick_id);
        chevron_tick_id = 0;
    }
    if (p2p_is_running())
        p2p_stop_sender(LOG_P2P);
    server_stop(LOG_SHARE);
    gtk_main_quit();
}

static void add_nav_group(GtkWidget *parent, int grp_idx, const char *heading,
                          const int *modes, const char **labels,
                          const char **icons, int count)
{
    if (grp_idx > 0) {
        GtkWidget *gsep = gtk_separator_new(GTK_ORIENTATION_HORIZONTAL);
        gtk_style_context_add_class(
            gtk_widget_get_style_context(gsep), "sidebar-group-sep");
        gtk_widget_set_no_show_all(gsep, TRUE);
        gtk_box_pack_start(GTK_BOX(parent), gsep, FALSE, FALSE, 0);
        app.sidebar_group_seps[grp_idx - 1] = gsep;
    }

    GtkWidget *sec = gtk_label_new(heading);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(sec), "sidebar-section-label");
    gtk_widget_set_halign(sec, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(parent), sec, FALSE, FALSE, 0);
    app.sidebar_section_labels[grp_idx] = sec;

    for (int i = 0; i < count; i++) {
        int m = modes[i];
        app.mode_btns[m] = gtk_button_new();
        char tip[64];
        snprintf(tip, sizeof(tip), "%s (Ctrl+%d)", labels[i], m + 1);
        gtk_widget_set_tooltip_text(app.mode_btns[m], tip);

        GtkWidget *bb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 9);

        GtkWidget *pill = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
        gtk_widget_set_size_request(pill, 3, 16);
        gtk_widget_set_valign(pill, GTK_ALIGN_CENTER);
        gtk_style_context_add_class(
            gtk_widget_get_style_context(pill), "vx-nav-pill");
        if (m == MODE_SHARE)
            gtk_style_context_add_class(
                gtk_widget_get_style_context(pill), "vx-nav-pill-active");
        app.sidebar_nav_pills[m] = pill;

        GtkWidget *ic = gtk_image_new_from_icon_name(
            icons[i], GTK_ICON_SIZE_MENU);
        GtkWidget *lb = gtk_label_new(labels[i]);
        gtk_label_set_xalign(GTK_LABEL(lb), 0.0);
        app.sidebar_nav_labels[m] = lb;

        gtk_box_pack_start(GTK_BOX(bb), pill, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(bb), ic, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(bb), lb, TRUE, TRUE, 0);
        gtk_container_add(GTK_CONTAINER(app.mode_btns[m]), bb);

        gtk_style_context_add_class(
            gtk_widget_get_style_context(app.mode_btns[m]),
            m == MODE_SHARE ? "sidebar-nav-active" : "sidebar-nav-btn");
        g_signal_connect(app.mode_btns[m], "clicked",
                         G_CALLBACK(on_mode_btn), GINT_TO_POINTER(m));
        gtk_box_pack_start(GTK_BOX(parent),
                           app.mode_btns[m], FALSE, FALSE, 1);
    }
}

/* ── Build 3-Zone Main Window ──────────────────────────────── */

void gui_build(void)
{
    app.sidebar_expanded = 1;
    app.sidebar_width = SIDEBAR_EXPANDED_DEFAULT;
    app.sidebar_last_expanded_width = SIDEBAR_EXPANDED_DEFAULT;

    app.css = gtk_css_provider_new();
    gtk_css_provider_load_from_data(
        app.css, gui_get_css_theme(), -1, NULL);
    gtk_style_context_add_provider_for_screen(
        gdk_screen_get_default(),
        GTK_STYLE_PROVIDER(app.css),
        GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);

    app.window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_default_size(GTK_WINDOW(app.window), 1120, 760);
    gtk_window_set_title(GTK_WINDOW(app.window), "Veil-Xfer v" APP_VERSION);
    g_signal_connect(app.window, "destroy", G_CALLBACK(on_quit), NULL);
    g_signal_connect(app.window, "key-press-event",
                     G_CALLBACK(on_window_key_press), NULL);

    app.header_bar = gtk_header_bar_new();
    gtk_header_bar_set_show_close_button(
        GTK_HEADER_BAR(app.header_bar), TRUE);
    gtk_header_bar_set_decoration_layout(
        GTK_HEADER_BAR(app.header_bar), ":minimize,maximize,close");
    gtk_header_bar_set_title(GTK_HEADER_BAR(app.header_bar), "Veil-Xfer");
    gtk_header_bar_set_subtitle(GTK_HEADER_BAR(app.header_bar), NULL);
    gtk_window_set_titlebar(GTK_WINDOW(app.window), app.header_bar);

    /* Root overlay allows seam toggle button & transparent resize handle to float over border */
    GtkWidget *root_overlay = gtk_overlay_new();
    gtk_container_add(GTK_CONTAINER(app.window), root_overlay);

    GtkWidget *root_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_container_add(GTK_CONTAINER(root_overlay), root_box);

    /* ══ ZONE 1: Clean Left Rail (200px <-> 64px) ═══════════ */
    app.sidebar = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_size_request(app.sidebar, SIDEBAR_EXPANDED_DEFAULT, -1);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.sidebar), "sidebar");

    /* Clean Brand Header: ONLY [Shield Icon] Veil-Xfer (height 56px, padding 0 16px) */
    app.sidebar_brand_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.sidebar_brand_box), "sidebar-brand");
    gtk_widget_set_size_request(app.sidebar_brand_box, -1, 56);
    gtk_widget_set_valign(app.sidebar_brand_box, GTK_ALIGN_CENTER);

    GtkWidget *shield_wrap = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(shield_wrap), "sidebar-shield-box");
    gtk_widget_set_valign(shield_wrap, GTK_ALIGN_CENTER);
    GtkWidget *brand_icon = gtk_image_new_from_icon_name(
        "security-high-symbolic", GTK_ICON_SIZE_MENU);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(brand_icon), "sidebar-brand-icon");
    gtk_container_add(GTK_CONTAINER(shield_wrap), brand_icon);
    gtk_box_pack_start(GTK_BOX(app.sidebar_brand_box),
                       shield_wrap, FALSE, FALSE, 0);

    app.sidebar_brand_text_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_valign(app.sidebar_brand_text_box, GTK_ALIGN_CENTER);
    GtkWidget *brand_title = gtk_label_new("Veil-Xfer");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(brand_title), "sidebar-brand-title");
    gtk_box_pack_start(GTK_BOX(app.sidebar_brand_text_box),
                       brand_title, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(app.sidebar_brand_box),
                       app.sidebar_brand_text_box, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(app.sidebar),
                       app.sidebar_brand_box, FALSE, FALSE, 0);

    /* Scrollable inner nav list (overflow-y auto, never horizontal scrollbar) */
    GtkWidget *nav_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(nav_scroll), "vx-plain-scroll");
    gtk_scrolled_window_set_policy(
        GTK_SCROLLED_WINDOW(nav_scroll),
        GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    GtkWidget *nav_list = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);

    const int transfer_modes[] = { MODE_SHARE, MODE_SEND, MODE_RECEIVE };
    const char *transfer_labels[] = { "Share", "Send", "Receive" };
    const char *transfer_icons[] = {
        "send-to-symbolic", "go-up-symbolic", "document-save-symbolic"
    };
    add_nav_group(nav_list, 0, "TRANSFER",
                  transfer_modes, transfer_labels, transfer_icons, 3);

    const int storage_modes[] = { MODE_VAULT };
    const char *storage_labels[] = { "Vault" };
    const char *storage_icons[] = { "channel-secure-symbolic" };
    add_nav_group(nav_list, 1, "STORAGE",
                  storage_modes, storage_labels, storage_icons, 1);

    const int infra_modes[] = { MODE_SERVER, MODE_P2P, MODE_ADVANCED };
    const char *infra_labels[] = { "Server", "P2P", "Advanced" };
    const char *infra_icons[] = {
        "network-server-symbolic",
        "system-users-symbolic",
        "preferences-system-symbolic"
    };
    add_nav_group(nav_list, 2, "INFRASTRUCTURE",
                  infra_modes, infra_labels, infra_icons, 3);

    gtk_container_add(GTK_CONTAINER(nav_scroll), nav_list);
    gtk_box_pack_start(GTK_BOX(app.sidebar), nav_scroll, TRUE, TRUE, 0);

    /* Sidebar footer: 1px #E5E7EB hairline + flush Terminal Logs anchor */
    GtkWidget *footer_wrap = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(footer_wrap), "sidebar-footer-wrap");

    app.sidebar_logs_btn = gtk_button_new();
    gtk_widget_set_size_request(app.sidebar_logs_btn, -1, 38);
    gtk_widget_set_tooltip_text(app.sidebar_logs_btn,
                                "Toggle Telemetry & Logs (Ctrl+L)");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.sidebar_logs_btn),
        "sidebar-logs-open");

    GtkWidget *lg_hb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 9);
    gtk_widget_set_halign(lg_hb, GTK_ALIGN_FILL);
    app.sidebar_logs_icon = gtk_image_new_from_icon_name(
        "utilities-terminal-symbolic", GTK_ICON_SIZE_MENU);
    gtk_image_set_pixel_size(GTK_IMAGE(app.sidebar_logs_icon), 16);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.sidebar_logs_icon), "vx-logs-icon");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.sidebar_logs_icon),
        "vx-logs-icon-active");

    app.sidebar_logs_lbl = gtk_label_new("Logs");
    gtk_label_set_xalign(GTK_LABEL(app.sidebar_logs_lbl), 0.0);
    app.sidebar_logs_metric = gtk_label_new("Ready");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.sidebar_logs_metric),
        "vx-logs-metric");

    gtk_box_pack_start(GTK_BOX(lg_hb),
                       app.sidebar_logs_icon, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(lg_hb),
                       app.sidebar_logs_lbl, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(lg_hb),
                     app.sidebar_logs_metric, FALSE, FALSE, 0);
    gtk_container_add(GTK_CONTAINER(app.sidebar_logs_btn), lg_hb);
    g_signal_connect(app.sidebar_logs_btn, "clicked",
                     G_CALLBACK(on_logs_anchor_clicked), NULL);

    gtk_box_pack_start(GTK_BOX(footer_wrap),
                       app.sidebar_logs_btn, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(app.sidebar),
                     footer_wrap, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(root_box), app.sidebar, FALSE, FALSE, 0);
    g_signal_connect(app.sidebar, "size-allocate",
                     G_CALLBACK(on_sidebar_size_alloc), NULL);

    /* ══ RIGHT COLUMN: Zone 2 (Main Stage) + Zone 3 (Drawer) ═ */
    GtkWidget *right_col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_hexpand(right_col, TRUE);
    gtk_widget_set_vexpand(right_col, TRUE);

    GtkWidget *content_wrap = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(content_wrap), "content-wrapper");
    gtk_widget_set_hexpand(content_wrap, TRUE);
    gtk_widget_set_vexpand(content_wrap, TRUE);

    app.main_stack = gtk_stack_new();
    gtk_stack_set_transition_type(
        GTK_STACK(app.main_stack), GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(GTK_STACK(app.main_stack), 100);
    gtk_widget_set_hexpand(app.main_stack, TRUE);
    gtk_widget_set_vexpand(app.main_stack, TRUE);

    GtkWidget *drawer = gui_drawer_build();

    gtk_stack_add_named(GTK_STACK(app.main_stack),
        gui_build_share_page(), "share");
    gtk_stack_add_named(GTK_STACK(app.main_stack),
        gui_build_recv_page(), "recv");
    gtk_stack_add_named(GTK_STACK(app.main_stack),
        gui_build_send_page(), "send");
    gtk_stack_add_named(GTK_STACK(app.main_stack),
        gui_build_vault_page(), "vault");
    gtk_stack_add_named(GTK_STACK(app.main_stack),
        gui_build_server_page(), "server");
    gtk_stack_add_named(GTK_STACK(app.main_stack),
        gui_build_p2p_page(), "p2p");
    gtk_stack_add_named(GTK_STACK(app.main_stack),
        gui_build_advanced_page(), "advanced");

    gtk_box_pack_start(GTK_BOX(content_wrap),
                       app.main_stack, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(right_col),
                       content_wrap, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(right_col), drawer, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(root_box), right_col, TRUE, TRUE, 0);

    /* ══ OVERLAY 1: Transparent 8px Drag-Resize Handle on Seam ═ */
    app.sidebar_resize_wrap = gtk_event_box_new();
    gtk_event_box_set_visible_window(
        GTK_EVENT_BOX(app.sidebar_resize_wrap), FALSE);
    gtk_widget_set_app_paintable(app.sidebar_resize_wrap, TRUE);
    gtk_widget_add_events(app.sidebar_resize_wrap,
        GDK_ENTER_NOTIFY_MASK | GDK_LEAVE_NOTIFY_MASK |
        GDK_BUTTON_PRESS_MASK | GDK_BUTTON_RELEASE_MASK |
        GDK_POINTER_MOTION_MASK);
    gtk_widget_set_size_request(app.sidebar_resize_wrap, 8, -1);
    gtk_widget_set_halign(app.sidebar_resize_wrap, GTK_ALIGN_START);
    gtk_widget_set_valign(app.sidebar_resize_wrap, GTK_ALIGN_FILL);
    g_signal_connect(app.sidebar_resize_wrap, "draw",
                     G_CALLBACK(resize_handle_draw), NULL);
    g_signal_connect(app.sidebar_resize_wrap, "enter-notify-event",
                     G_CALLBACK(resize_on_enter), NULL);
    g_signal_connect(app.sidebar_resize_wrap, "leave-notify-event",
                     G_CALLBACK(resize_on_leave), NULL);
    g_signal_connect(app.sidebar_resize_wrap, "button-press-event",
                     G_CALLBACK(resize_on_press), NULL);
    g_signal_connect(app.sidebar_resize_wrap, "motion-notify-event",
                     G_CALLBACK(resize_on_motion), NULL);
    g_signal_connect(app.sidebar_resize_wrap, "button-release-event",
                     G_CALLBACK(resize_on_release), NULL);
    gtk_overlay_add_overlay(GTK_OVERLAY(root_overlay),
                            app.sidebar_resize_wrap);

    /* ══ OVERLAY 2: 24x24 Circular Seam Toggle (40x40 hit slop) ═ */
    app.sidebar_seam_wrap = gtk_event_box_new();
    gtk_event_box_set_visible_window(
        GTK_EVENT_BOX(app.sidebar_seam_wrap), FALSE);
    gtk_widget_add_events(app.sidebar_seam_wrap, GDK_BUTTON_PRESS_MASK);
    gtk_widget_set_size_request(app.sidebar_seam_wrap, 40, 40);
    gtk_widget_set_halign(app.sidebar_seam_wrap, GTK_ALIGN_START);
    gtk_widget_set_valign(app.sidebar_seam_wrap, GTK_ALIGN_START);
    g_signal_connect(app.sidebar_seam_wrap, "button-press-event",
                     G_CALLBACK(on_seam_wrap_click), NULL);

    app.sidebar_toggle_btn = gtk_button_new();
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.sidebar_toggle_btn),
        "vx-seam-toggle");
    gtk_widget_set_size_request(app.sidebar_toggle_btn, 24, 24);
    gtk_widget_set_halign(app.sidebar_toggle_btn, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(app.sidebar_toggle_btn, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(app.sidebar_toggle_btn,
                                "Collapse / Expand Sidebar");

    app.sidebar_chevron_da = gtk_drawing_area_new();
    gtk_widget_set_size_request(app.sidebar_chevron_da, 14, 14);
    g_signal_connect(app.sidebar_chevron_da, "draw",
                     G_CALLBACK(chevron_draw), NULL);
    gtk_container_add(GTK_CONTAINER(app.sidebar_toggle_btn),
                      app.sidebar_chevron_da);
    g_signal_connect(app.sidebar_toggle_btn, "clicked",
                     G_CALLBACK(on_toggle_sidebar), NULL);
    gtk_container_add(GTK_CONTAINER(app.sidebar_seam_wrap),
                      app.sidebar_toggle_btn);

    gtk_overlay_add_overlay(GTK_OVERLAY(root_overlay),
                            app.sidebar_seam_wrap);

    sync_seam_positions(SIDEBAR_EXPANDED_DEFAULT);

    gtk_widget_show_all(app.window);
    if (app.drawer_stack)
        gtk_stack_set_visible_child_name(GTK_STACK(app.drawer_stack), "logs");
    gui_drawer_sync_mode(MODE_SHARE);

    gui_post_log(LOG_SHARE,
        "Cipher suite ready: AES-256-GCM • RSA-4096 • HKDF-SHA256 • PBKDF2-1M");
    gui_post_log(LOG_SHARE,
        "Multi-Tor status: %d circuit(s) detected — drop files or click Start Sharing",
        tor_active_count());
}
