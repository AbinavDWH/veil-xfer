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

#include "gui_drawer.h"
#include "gui_primitives.h"
#include "gui_widgets.h"
#include "gui_helpers.h"
#include "tor.h"
#include "storage.h"

static const char *mode_name_for(int mode)
{
    switch (mode) {
    case MODE_SHARE:    return "Share";
    case MODE_RECEIVE:  return "Receive";
    case MODE_SEND:     return "Send";
    case MODE_VAULT:    return "Vault";
    case MODE_SERVER:   return "Server";
    case MODE_P2P:      return "P2P";
    case MODE_ADVANCED: return "Advanced";
    default:            return "Idle";
    }
}

static GtkWidget *make_stat_tile(const char *key, const char *init_val,
                                 gboolean green_accent, GtkWidget **val_out)
{
    GtkWidget *tile = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(tile), "vx-stat-tile");
    gtk_widget_set_hexpand(tile, TRUE);

    GtkWidget *k = gtk_label_new(key);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(k), "vx-stat-key");
    gtk_widget_set_halign(k, GTK_ALIGN_START);

    GtkWidget *v = gtk_label_new(init_val);
    GtkStyleContext *vsc = gtk_widget_get_style_context(v);
    gtk_style_context_add_class(vsc, "vx-stat-val");
    if (green_accent)
        gtk_style_context_add_class(vsc, "vx-stat-val-green");
    gtk_widget_set_halign(v, GTK_ALIGN_START);

    gtk_box_pack_start(GTK_BOX(tile), k, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(tile), v, FALSE, FALSE, 0);
    if (val_out) *val_out = v;
    return tile;
}

static GtkWidget *make_log_pane(GtkWidget **view_out, GtkTextBuffer **buf_out)
{
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(
        GTK_SCROLLED_WINDOW(scroll),
        GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_min_content_height(
        GTK_SCROLLED_WINDOW(scroll), 124);

    GtkWidget *tv = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(tv), FALSE);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(tv), FALSE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(tv), GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(tv), 8);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(tv), 6);
    gtk_text_view_set_bottom_margin(GTK_TEXT_VIEW(tv), 6);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(tv), "log-area");

    *view_out = tv;
    *buf_out  = gtk_text_view_get_buffer(GTK_TEXT_VIEW(tv));
    gtk_container_add(GTK_CONTAINER(scroll), tv);
    return scroll;
}

static void refresh_tab_styles(void)
{
    for (int i = 0; i < 3; i++) {
        if (!app.drawer_tab_btns[i]) continue;
        GtkStyleContext *sc =
            gtk_widget_get_style_context(app.drawer_tab_btns[i]);
        if (i == app.drawer_active_tab && app.drawer_expanded)
            gtk_style_context_add_class(sc, "vx-drawer-tab-active");
        else
            gtk_style_context_remove_class(sc, "vx-drawer-tab-active");
    }

    if (app.drawer_bar) {
        GtkStyleContext *bsc = gtk_widget_get_style_context(app.drawer_bar);
        gtk_style_context_remove_class(bsc, "vx-drawer-bar");
        gtk_style_context_remove_class(bsc, "vx-drawer-bar-collapsed");
        gtk_style_context_add_class(bsc,
            app.drawer_expanded ? "vx-drawer-bar"
                                : "vx-drawer-bar-collapsed");
    }

    if (app.drawer_toggle_btn) {
        GtkWidget *img = gtk_bin_get_child(GTK_BIN(app.drawer_toggle_btn));
        if (GTK_IS_IMAGE(img))
            gtk_image_set_from_icon_name(GTK_IMAGE(img),
                app.drawer_expanded ? "pan-down-symbolic"
                                    : "pan-up-symbolic",
                GTK_ICON_SIZE_MENU);
    }

    /* Logs anchor: recessed #ECEFF2 well (#4B5563 icon) -> elevated white cap (#15803D icon) when open */
    if (app.sidebar_logs_btn) {
        GtkStyleContext *lsc =
            gtk_widget_get_style_context(app.sidebar_logs_btn);
        gtk_style_context_remove_class(lsc, "sidebar-logs-well");
        gtk_style_context_remove_class(lsc, "sidebar-logs-open");
        gtk_style_context_add_class(lsc,
            app.drawer_expanded ? "sidebar-logs-open"
                                : "sidebar-logs-well");
    }
    if (app.sidebar_logs_icon) {
        GtkStyleContext *isc =
            gtk_widget_get_style_context(app.sidebar_logs_icon);
        if (app.drawer_expanded)
            gtk_style_context_add_class(isc, "vx-logs-icon-active");
        else
            gtk_style_context_remove_class(isc, "vx-logs-icon-active");
    }
}

void gui_drawer_set_expanded(gboolean expanded)
{
    app.drawer_expanded = expanded ? 1 : 0;
    if (app.drawer_revealer)
        gtk_revealer_set_reveal_child(
            GTK_REVEALER(app.drawer_revealer), expanded);
    refresh_tab_styles();
}

void gui_drawer_select_tab(int tab_index)
{
    if (tab_index < 0 || tab_index > 2) return;
    static const char *names[3] = { "transfer", "sharelink", "logs" };

    if (app.drawer_expanded && app.drawer_active_tab == tab_index) {
        gui_drawer_set_expanded(FALSE);
        return;
    }

    app.drawer_active_tab = tab_index;
    if (app.drawer_stack)
        gtk_stack_set_visible_child_name(
            GTK_STACK(app.drawer_stack), names[tab_index]);
    gui_drawer_set_expanded(TRUE);
}

void gui_drawer_sync_mode(int mode)
{
    static const char *names[7] = {
        "log_share", "log_recv", "log_send", "log_vault",
        "log_server", "log_p2p", "log_advanced"
    };
    if (mode >= 0 && mode < 7 && app.drawer_log_stack)
        gtk_stack_set_visible_child_name(
            GTK_STACK(app.drawer_log_stack), names[mode]);
    if (app.drawer_stat_mode)
        gtk_label_set_text(GTK_LABEL(app.drawer_stat_mode),
                           mode_name_for(mode));
}

void gui_drawer_update_address(const char *addr)
{
    if (!addr) return;
    if (app.drawer_share_addr_lbl)
        gtk_label_set_text(GTK_LABEL(app.drawer_share_addr_lbl), addr);
    if (app.drawer_qr_widget)
        vx_qr_widget_set_text(app.drawer_qr_widget, addr);
    if (app.drawer_summary_pulse) {
        gboolean live = (strcmp(addr, "Offline") != 0 && *addr != '\0');
        vx_status_pulse_set_state(app.drawer_summary_pulse,
            live ? VX_PULSE_ACTIVE : VX_PULSE_READY);
    }
}

void gui_drawer_update_fileid(const char *file_id)
{
    if (app.drawer_share_fileid_lbl && file_id)
        gtk_label_set_text(GTK_LABEL(app.drawer_share_fileid_lbl), file_id);
}

void gui_drawer_update_transfer(int target, double fraction,
                                const char *phase_text,
                                const char *speed_text)
{
    (void)target;
    if (app.drawer_transfer_bar)
        vx_transfer_bar_update(app.drawer_transfer_bar,
                               fraction, phase_text, speed_text, NULL);
    if (app.sidebar_logs_metric) {
        gboolean active = (fraction > 0.01 && fraction < 0.999);
        const char *mtxt = active && speed_text && *speed_text
            ? speed_text
            : (fraction >= 0.999 ? "Live" : "Ready");
        gtk_label_set_text(GTK_LABEL(app.sidebar_logs_metric), mtxt);
        GtkStyleContext *msc =
            gtk_widget_get_style_context(app.sidebar_logs_metric);
        if (active || fraction >= 0.999)
            gtk_style_context_add_class(msc, "vx-logs-metric-live");
        else
            gtk_style_context_remove_class(msc, "vx-logs-metric-live");
    }
}

void gui_drawer_update_counts(int downloads, int uploads, int peers)
{
    char buf[32];
    if (app.drawer_stat_dl && downloads >= 0) {
        snprintf(buf, sizeof(buf), "%d", downloads);
        gtk_label_set_text(GTK_LABEL(app.drawer_stat_dl), buf);
    }
    if (app.drawer_stat_up && uploads >= 0) {
        snprintf(buf, sizeof(buf), "%d", uploads);
        gtk_label_set_text(GTK_LABEL(app.drawer_stat_up), buf);
    }
    if (app.drawer_stat_peers && peers >= 0) {
        snprintf(buf, sizeof(buf), "%d", peers);
        gtk_label_set_text(GTK_LABEL(app.drawer_stat_peers), buf);
    }
}

void gui_drawer_update_summary(const char *summary_line)
{
    if (!app.drawer_summary_lbl || !summary_line) return;
    /* Strip trailing newline for single-line summary */
    char clean[140];
    size_t i = 0;
    while (summary_line[i] && summary_line[i] != '\n' &&
           summary_line[i] != '\r' && i < sizeof(clean) - 1) {
        clean[i] = summary_line[i];
        i++;
    }
    clean[i] = '\0';
    gtk_label_set_text(GTK_LABEL(app.drawer_summary_lbl), clean);
}

/* ── Callbacks ─────────────────────────────────────────────── */

static void on_tab0(GtkButton *b, gpointer u)
{ (void)b; (void)u; gui_drawer_select_tab(0); }
static void on_tab1(GtkButton *b, gpointer u)
{ (void)b; (void)u; gui_drawer_select_tab(1); }
static void on_tab2(GtkButton *b, gpointer u)
{ (void)b; (void)u; gui_drawer_select_tab(2); }

static void on_drawer_toggle(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    gui_drawer_set_expanded(!app.drawer_expanded);
}

static void on_copy_share_addr(GtkButton *b, gpointer u)
{
    (void)u;
    if (!app.drawer_share_addr_lbl) return;
    const char *txt = gtk_label_get_text(
        GTK_LABEL(app.drawer_share_addr_lbl));
    if (txt && *txt) {
        gtk_clipboard_set_text(
            gtk_clipboard_get(GDK_SELECTION_CLIPBOARD), txt, -1);
        vx_copy_cap_flash(GTK_WIDGET(b));
        gui_post_log(app.current_mode, "Share link copied to clipboard");
    }
}

static void on_clear_active_log(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    GtkTextBuffer *bufs[7] = {
        app.share_log_buf, app.recv_log_buf, app.send_log_buf,
        app.vault_log_buf, app.server_log_buf, app.p2p_log_buf,
        app.adv_log_buf
    };
    if (app.current_mode >= 0 && app.current_mode < 7 &&
        bufs[app.current_mode]) {
        gtk_text_buffer_set_text(bufs[app.current_mode], "", 0);
        gui_drawer_update_summary("Log cleared");
    }
}

/* ── Build Telemetry Drawer ────────────────────────────────── */

GtkWidget *gui_drawer_build(void)
{
    app.drawer_expanded   = 1;
    app.drawer_active_tab = 2; /* Start on Crypto Logs — zero duplicate transfer bar */

    app.drawer = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.drawer), "vx-drawer");

    /* Tab bar header */
    app.drawer_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.drawer_bar), "vx-drawer-bar");

    const char *tab_labels[3] = {
        "Active Transfer",
        "Share Link & QR",
        "Crypto Logs"
    };
    const char *tab_icons[3] = {
        "network-transmit-receive-symbolic",
        "view-grid-symbolic",
        "utilities-terminal-symbolic"
    };
    GCallback tab_cbs[3] = {
        G_CALLBACK(on_tab0),
        G_CALLBACK(on_tab1),
        G_CALLBACK(on_tab2)
    };

    for (int i = 0; i < 3; i++) {
        app.drawer_tab_btns[i] = vx_icon_btn_new(
            tab_icons[i], tab_labels[i], "vx-drawer-tab");
        g_signal_connect(app.drawer_tab_btns[i], "clicked",
                         tab_cbs[i], NULL);
        gtk_box_pack_start(GTK_BOX(app.drawer_bar),
                           app.drawer_tab_btns[i], FALSE, FALSE, 0);
    }

    /* Live single-line summary on the right */
    GtkWidget *spacer = gtk_label_new("");
    gtk_widget_set_hexpand(spacer, TRUE);
    gtk_box_pack_start(GTK_BOX(app.drawer_bar), spacer, TRUE, TRUE, 0);

    app.drawer_summary_pulse = vx_status_pulse_new(VX_PULSE_READY, 12);
    gtk_box_pack_start(GTK_BOX(app.drawer_bar),
                       app.drawer_summary_pulse, FALSE, FALSE, 4);

    app.drawer_summary_lbl = gtk_label_new("Multi-Tor Ready • AES-256-GCM");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.drawer_summary_lbl),
        "vx-drawer-summary");
    gtk_label_set_ellipsize(GTK_LABEL(app.drawer_summary_lbl),
                            PANGO_ELLIPSIZE_END);
    gtk_label_set_max_width_chars(GTK_LABEL(app.drawer_summary_lbl), 42);
    gtk_box_pack_start(GTK_BOX(app.drawer_bar),
                       app.drawer_summary_lbl, FALSE, FALSE, 4);

    app.drawer_toggle_btn = gtk_button_new();
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.drawer_toggle_btn),
        "sidebar-toggle-btn");
    GtkWidget *timg = gtk_image_new_from_icon_name(
        "pan-down-symbolic", GTK_ICON_SIZE_MENU);
    gtk_container_add(GTK_CONTAINER(app.drawer_toggle_btn), timg);
    gtk_widget_set_tooltip_text(app.drawer_toggle_btn,
                                "Collapse / Expand telemetry drawer");
    g_signal_connect(app.drawer_toggle_btn, "clicked",
                     G_CALLBACK(on_drawer_toggle), NULL);
    gtk_box_pack_end(GTK_BOX(app.drawer_bar),
                     app.drawer_toggle_btn, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(app.drawer),
                       app.drawer_bar, FALSE, FALSE, 0);

    /* Collapsible Body */
    app.drawer_revealer = gtk_revealer_new();
    gtk_revealer_set_transition_type(
        GTK_REVEALER(app.drawer_revealer),
        GTK_REVEALER_TRANSITION_TYPE_SLIDE_UP);
    gtk_revealer_set_transition_duration(
        GTK_REVEALER(app.drawer_revealer), 200);
    gtk_revealer_set_reveal_child(
        GTK_REVEALER(app.drawer_revealer), TRUE);

    app.drawer_stack = gtk_stack_new();
    gtk_stack_set_transition_type(
        GTK_STACK(app.drawer_stack), GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(GTK_STACK(app.drawer_stack), 150);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.drawer_stack), "vx-drawer-body");

    /* ── Tab 1: Active Transfer ─────────────────────────── */
    GtkWidget *t_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    app.drawer_transfer_bar = vx_transfer_bar_new();
    gtk_box_pack_start(GTK_BOX(t_box),
                       app.drawer_transfer_bar, FALSE, FALSE, 0);

    GtkWidget *tiles = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_pack_start(GTK_BOX(tiles),
        make_stat_tile("WORKSPACE", "Share", TRUE, &app.drawer_stat_mode),
        TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(tiles),
        make_stat_tile("DOWNLOADS", "0", FALSE, &app.drawer_stat_dl),
        TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(tiles),
        make_stat_tile("UPLOADS", "0", FALSE, &app.drawer_stat_up),
        TRUE, TRUE, 0);

    char peer_init[16];
    snprintf(peer_init, sizeof(peer_init), "%d",
             tor_active_count() + storage_active_subserver_count());
    gtk_box_pack_start(GTK_BOX(tiles),
        make_stat_tile("CIRCUITS / SUBS", peer_init, FALSE,
                       &app.drawer_stat_peers),
        TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(t_box), tiles, FALSE, FALSE, 0);

    gtk_stack_add_named(GTK_STACK(app.drawer_stack), t_box, "transfer");

    /* ── Tab 2: Share Link & QR ─────────────────────────── */
    GtkWidget *qr_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 14);
    app.drawer_qr_widget = vx_qr_widget_new(112);
    gtk_box_pack_start(GTK_BOX(qr_row),
                       app.drawer_qr_widget, FALSE, FALSE, 0);

    GtkWidget *qr_meta = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_valign(qr_meta, GTK_ALIGN_CENTER);

    GtkWidget *addr_hdr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *addr_title = gtk_label_new("Active Endpoint / .onion Address");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(addr_title), "vx-stat-key");
    gtk_box_pack_start(GTK_BOX(addr_hdr), addr_title, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(addr_hdr),
        vx_crypto_badge_new("v3 Onion", VX_BADGE_GREEN), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(qr_meta), addr_hdr, FALSE, FALSE, 0);

    GtkWidget *addr_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    app.drawer_share_addr_lbl = gtk_label_new("Offline");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.drawer_share_addr_lbl), "addr-lbl");
    gtk_label_set_selectable(GTK_LABEL(app.drawer_share_addr_lbl), TRUE);
    gtk_label_set_ellipsize(GTK_LABEL(app.drawer_share_addr_lbl),
                            PANGO_ELLIPSIZE_MIDDLE);
    gtk_widget_set_hexpand(app.drawer_share_addr_lbl, TRUE);
    gtk_box_pack_start(GTK_BOX(addr_row),
                       app.drawer_share_addr_lbl, TRUE, TRUE, 0);

    GtkWidget *cp_btn = vx_copy_cap_new(
        "Copy", FALSE, G_CALLBACK(on_copy_share_addr), NULL);
    gtk_box_pack_start(GTK_BOX(addr_row), cp_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(qr_meta), addr_row, FALSE, FALSE, 0);

    GtkWidget *fid_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *fid_key = gtk_label_new("Last File ID:");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(fid_key), "dim-text");
    app.drawer_share_fileid_lbl = gtk_label_new("\xe2\x80\x94");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.drawer_share_fileid_lbl),
        "fileid-lbl");
    gtk_label_set_selectable(GTK_LABEL(app.drawer_share_fileid_lbl), TRUE);
    gtk_label_set_ellipsize(GTK_LABEL(app.drawer_share_fileid_lbl),
                            PANGO_ELLIPSIZE_MIDDLE);
    gtk_widget_set_hexpand(app.drawer_share_fileid_lbl, TRUE);
    gtk_box_pack_start(GTK_BOX(fid_row), fid_key, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(fid_row),
                       app.drawer_share_fileid_lbl, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(qr_meta), fid_row, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(qr_row), qr_meta, TRUE, TRUE, 0);
    gtk_stack_add_named(GTK_STACK(app.drawer_stack), qr_row, "sharelink");

    /* ── Tab 3: Crypto Logs (unified per-mode stack) ────── */
    GtkWidget *log_wrap = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    GtkWidget *log_hdr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_pack_start(GTK_BOX(log_hdr),
        vx_crypto_badge_new("AES-256-GCM", VX_BADGE_GREEN), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(log_hdr),
        vx_crypto_badge_new("HKDF-SHA256", VX_BADGE_NEUTRAL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(log_hdr),
        gtk_label_new(""), TRUE, TRUE, 0);
    GtkWidget *clr_log = vx_btn_new("Clear Log", "sec-btn");
    g_signal_connect(clr_log, "clicked",
                     G_CALLBACK(on_clear_active_log), NULL);
    gtk_box_pack_end(GTK_BOX(log_hdr), clr_log, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(log_wrap), log_hdr, FALSE, FALSE, 0);

    app.drawer_log_stack = gtk_stack_new();
    gtk_stack_set_transition_type(
        GTK_STACK(app.drawer_log_stack),
        GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(
        GTK_STACK(app.drawer_log_stack), 120);

    gtk_stack_add_named(GTK_STACK(app.drawer_log_stack),
        make_log_pane(&app.share_log_view,  &app.share_log_buf),  "log_share");
    gtk_stack_add_named(GTK_STACK(app.drawer_log_stack),
        make_log_pane(&app.recv_log_view,   &app.recv_log_buf),   "log_recv");
    gtk_stack_add_named(GTK_STACK(app.drawer_log_stack),
        make_log_pane(&app.send_log_view,   &app.send_log_buf),   "log_send");
    gtk_stack_add_named(GTK_STACK(app.drawer_log_stack),
        make_log_pane(&app.vault_log_view,  &app.vault_log_buf),  "log_vault");
    gtk_stack_add_named(GTK_STACK(app.drawer_log_stack),
        make_log_pane(&app.server_log_view, &app.server_log_buf), "log_server");
    gtk_stack_add_named(GTK_STACK(app.drawer_log_stack),
        make_log_pane(&app.p2p_log_view,    &app.p2p_log_buf),    "log_p2p");
    gtk_stack_add_named(GTK_STACK(app.drawer_log_stack),
        make_log_pane(&app.adv_log_view,    &app.adv_log_buf),    "log_advanced");

    gtk_box_pack_start(GTK_BOX(log_wrap),
                       app.drawer_log_stack, TRUE, TRUE, 0);
    gtk_stack_add_named(GTK_STACK(app.drawer_stack), log_wrap, "logs");

    gtk_stack_set_visible_child_name(
        GTK_STACK(app.drawer_stack), "logs");
    gtk_container_add(GTK_CONTAINER(app.drawer_revealer), app.drawer_stack);
    gtk_box_pack_start(GTK_BOX(app.drawer),
                       app.drawer_revealer, FALSE, FALSE, 0);

    refresh_tab_styles();
    return app.drawer;
}
