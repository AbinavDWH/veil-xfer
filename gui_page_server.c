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

#include "gui_page_server.h"
#include "gui_helpers.h"
#include "gui_primitives.h"
#include "gui_widgets.h"
#include "gui_page_share.h"
#include "server.h"
#include "storage.h"
#include "util.h"
#include "onion.h"
#include "sub_tor.h"

#include <limits.h>

/* strtol-based parse: the whole string must be a number in [lo, hi] */
static int parse_int(const char *s, long lo, long hi, int *out)
{
    if (!s || !*s) return 0;
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno || end == s || *end != '\0' || v < lo || v > hi)
        return 0;
    *out = (int)v;
    return 1;
}

static void update_stats(void);
static void refresh_stored_files(void);

static GtkWidget *mkbtn(const char *label, const char *cls)
{
    GtkWidget *b = gtk_button_new_with_label(label);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(b), cls);
    return b;
}

static void refresh_sub_list(void)
{
    if (!app.server_sub_store) return;
    gtk_list_store_clear(app.server_sub_store);

    pthread_mutex_lock(&app.subserver_mutex);
    for (int i = 0; i < app.num_sub_servers; i++) {
        SubServer *ss = &app.sub_servers[i];

        char idx_str[16], port_str[16], chunk_str[32];
        snprintf(idx_str, sizeof(idx_str), "#%d", i);
        snprintf(port_str, sizeof(port_str), "%d", ss->port);
        snprintf(chunk_str, sizeof(chunk_str), "%d", ss->chunk_count);

        const char *onion = ss->tor_ready ? ss->onion_addr : "\xe2\x80\x94";

        const char *status;
        if (!ss->active)
            status = "Stopped";
        else if (ss->tor_ready)
            status = "Online (.onion)";
        else if (ss->tor_pid > 0)
            status = "Tor starting...";
        else
            status = "LAN only";

        GtkTreeIter it;
        gtk_list_store_append(app.server_sub_store, &it);
        gtk_list_store_set(app.server_sub_store, &it,
            SUBCOL_INDEX, idx_str,
            SUBCOL_PORT, port_str,
            SUBCOL_ONION, onion,
            SUBCOL_STATUS, status,
            SUBCOL_CHUNKS, chunk_str,
            SUBCOL_ENABLED, ss->active ? "Yes" : "No",
            -1);
    }
    pthread_mutex_unlock(&app.subserver_mutex);
}

/* T-29B: 1 from on_start_tor_subs until tor_start_thread's completion
   idle has run. GTK thread only. While set, Start-Tor, Add, Batch-add
   and server Start stay insensitive (they would race the worker on
   app.sub_servers / sub-server Tor); the Stop buttons stay usable. */
static int tor_worker_busy;

static void set_tor_busy(int busy)
{
    tor_worker_busy = busy;
    gtk_widget_set_sensitive(app.server_tor_start_btn, !busy);
    gtk_widget_set_sensitive(app.server_add_sub_btn, !busy);
    gtk_widget_set_sensitive(app.server_batch_btn, !busy);
    if (!app.server_running)
        gtk_widget_set_sensitive(app.server_start_btn, !busy);
}

static gboolean refresh_sub_list_idle(gpointer data)
{
    (void)data;
    refresh_sub_list();
    update_stats();
    set_tor_busy(0);
    return G_SOURCE_REMOVE;
}

static void *tor_start_thread(void *arg)
{
    int count = *(int *)arg;
    free(arg);
    sub_tor_start_selected(count, LOG_SERVER);
    g_idle_add(refresh_sub_list_idle, NULL);
    return NULL;
}

static void on_start_tor_subs(GtkButton *b, gpointer u)
{
    (void)b; (void)u;

    const char *text = gtk_entry_get_text(
        GTK_ENTRY(app.server_tor_count_entry));
    int count = 0;

    if (!parse_int(text, 1, INT_MAX, &count))
        count = 0;    /* empty/invalid: use the default below */

    if (count <= 0) {
        count = app.num_sub_servers;
        if (count > 8) count = 8;
    }

    if (count <= 0) {
        gui_post_log(LOG_SERVER,
            "No sub-servers to start Tor for. "
            "Add sub-servers first.");
        return;
    }

    if (count > app.num_sub_servers)
        count = app.num_sub_servers;

    app.user_tor_count = count;

    gui_post_log(LOG_SERVER,
        "Starting %d independent Tor services (background)...",
        count);

    set_tor_busy(1);

    int *cnt = malloc(sizeof(int));
    if (!cnt) {
        gui_post_log(LOG_SERVER, "Out of memory");
        set_tor_busy(0);
        return;
    }
    *cnt = count;
    pthread_t t;
    if (pthread_create(&t, NULL, tor_start_thread, cnt) != 0) {
        free(cnt);
        gui_post_log(LOG_SERVER, "Failed to start Tor worker thread");
        set_tor_busy(0);
        return;
    }
    pthread_detach(t);
}

static void on_stop_tor_subs(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    sub_tor_stop_all(LOG_SERVER);
    refresh_sub_list();
    update_stats();
    /* T-29B: a running worker re-enables it from its completion idle */
    gtk_widget_set_sensitive(app.server_tor_start_btn, !tor_worker_busy);
}

static void on_copy_onion(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    const char *addr = onion_get_full_address();
    if (addr) {
        gtk_clipboard_set_text(
            gtk_clipboard_get(GDK_SELECTION_CLIPBOARD),
            addr, -1);
        vx_copy_cap_flash(app.server_onion_copy_btn);
        gui_post_log(LOG_SERVER, "Onion address copied");
    } else {
        gui_post_log(LOG_SERVER, "No onion address yet");
    }
}

static void update_stats(void)
{
    if (!app.server_stats_label) return;

    int active = storage_active_subserver_count();

    pthread_mutex_lock(&app.subserver_mutex);
    int total = app.num_sub_servers;
    int min_port = 0, max_port = 0;
    if (total > 0) {
        min_port = app.sub_servers[0].port;
        max_port = app.sub_servers[total - 1].port;
    }
    pthread_mutex_unlock(&app.subserver_mutex);

    char stats[512];
    if (total > 0) {
        snprintf(stats, sizeof(stats),
            "Sub-servers: %d/%d active | "
            "Ports: %d\xe2\x80\x93%d | "
            "Files: %d | Up: %d | Down: %d",
            active, total, min_port, max_port,
            app.stored_file_count,
            app.upload_count, app.download_count);
    } else {
        snprintf(stats, sizeof(stats),
            "Sub-servers: 0 | Files: %d | Up: %d | Down: %d",
            app.stored_file_count,
            app.upload_count, app.download_count);
    }

    gtk_label_set_text(GTK_LABEL(app.server_stats_label), stats);
}

static void refresh_stored_files(void)
{
    if (!app.server_files_store) return;
    gtk_list_store_clear(app.server_files_store);

    pthread_mutex_lock(&app.stored_mutex);
    for (int i = 0; i < app.stored_file_count; i++) {
        StoredFileMeta *m = &app.stored_files[i];
        char sz[64], id_s[20], ch[32], ts[64];
        human_size(m->original_size, sz, sizeof(sz));
        snprintf(id_s, sizeof(id_s), "%.16s...", m->file_id);
        snprintf(ch, sizeof(ch), "%u chunks", m->chunk_count);
        struct tm tmv;
        if (localtime_r(&m->upload_time, &tmv))
            strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M", &tmv);
        else strcpy(ts, "unknown");

        /* original_name is uploader-controlled: GTK needs valid UTF-8 */
        char *name_v = g_utf8_make_valid(m->original_name, -1);

        GtkTreeIter it;
        gtk_list_store_append(app.server_files_store, &it);
        gtk_list_store_set(app.server_files_store, &it,
            COL_ICON, "document-save-symbolic",
            COL_NAME, name_v,
            COL_SIZE, sz, COL_PATH, ch,
            COL_STATUS, ts, COL_ID, id_s, -1);
        g_free(name_v);
    }
    pthread_mutex_unlock(&app.stored_mutex);
}

static void on_start(GtkButton *b, gpointer u)
{
    (void)b; (void)u;

    /* T-29B/R7-a: Start stays clickable while busy if the server was
       started from the Share page; don't add sub-servers under the worker */
    if (tor_worker_busy) {
        gui_post_log(LOG_SERVER,
            "Tor start in progress, try again when it finishes");
        return;
    }

    const char *text = gtk_entry_get_text(
        GTK_ENTRY(app.server_tor_count_entry));
    int count = 0;
    if (!parse_int(text, 1, INT_MAX, &count))
        count = 0;    /* empty/invalid: use the default below */

    if (count <= 0) {
        count = app.num_sub_servers;
        if (count > 8) count = 8;
        if (count == 0) count = 1;
    }
    app.user_tor_count = count;
    gui_post_log(LOG_SERVER,
        "Will start independent Tor for %d sub-servers.",
        app.user_tor_count);

    /* Auto-create sub-servers if none exist yet */
    if (app.num_sub_servers < count) {
        int need = count - app.num_sub_servers;
        gui_post_log(LOG_SERVER,
            "Auto-creating %d sub-server(s)...", need);
        storage_add_subservers_batch(need, LOG_SERVER);
    }

    if (server_start(LOG_SERVER) != 0) {
        /* T-63: not running (bind failed): keep Start/Stop as they are */
        refresh_sub_list();
        update_stats();
        return;
    }
    gtk_widget_set_sensitive(app.server_start_btn, FALSE);
    gtk_widget_set_sensitive(app.server_stop_btn, TRUE);

    if (app.server_onion_status)
        gtk_label_set_markup(
            GTK_LABEL(app.server_onion_status),
            "<span color='#ffa726'>Starting...</span>");
    if (app.server_onion_label)
        gtk_label_set_text(
            GTK_LABEL(app.server_onion_label),
            "Waiting for Tor...");

    refresh_stored_files();
    refresh_sub_list();
    update_stats();
    gui_share_sync_server_state(1);
}
static void on_stop(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    server_stop(LOG_SERVER);
    gtk_widget_set_sensitive(app.server_start_btn, !tor_worker_busy);  /* T-29B */
    gtk_widget_set_sensitive(app.server_stop_btn, FALSE);

    if (app.server_onion_status)
        gtk_label_set_markup(GTK_LABEL(app.server_onion_status),
            "<span color='#6B7280'>Offline</span>");
    if (app.server_onion_label)
        gtk_label_set_text(GTK_LABEL(app.server_onion_label),
            "Not running");

    refresh_sub_list();
    update_stats();
    gui_share_sync_server_state(0);
}

static void on_refresh(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    refresh_stored_files();
    refresh_sub_list();
    update_stats();
    gui_post_log(LOG_SERVER,
        "Refreshed (%d files, %d sub-servers)",
        app.stored_file_count,
        storage_active_subserver_count());
}

static void on_add_sub(GtkButton *b, gpointer u)
{
    (void)b; (void)u;

    const char *text = gtk_entry_get_text(
        GTK_ENTRY(app.server_subserver_entry));
    if (!text || !*text) {
        gui_post_log(LOG_SERVER, "Enter port (%d\xe2\x80\x93%d)",
            SUB_PORT_BASE, SUB_PORT_MAX);
        return;
    }

    int port = 0;
    if (!parse_int(text, SUB_PORT_BASE, SUB_PORT_MAX, &port)) {
        gui_post_log(LOG_SERVER, "Port %s out of range [%d\xe2\x80\x93%d]",
            text, SUB_PORT_BASE, SUB_PORT_MAX);
        return;
    }

    int idx = storage_add_subserver("127.0.0.1", port, LOG_SERVER);
    if (idx >= 0)
        storage_start_subserver(idx, LOG_SERVER);

    gtk_entry_set_text(GTK_ENTRY(app.server_subserver_entry), "");
    refresh_sub_list();
    update_stats();
}

static void on_batch_add(GtkButton *b, gpointer u)
{
    (void)b; (void)u;

    const char *text = gtk_entry_get_text(
        GTK_ENTRY(app.server_batch_entry));
    if (!text || !*text) {
        gui_post_log(LOG_SERVER, "Enter number of sub-servers (1\xe2\x80\x93%d)",
            MAX_SUB_SERVERS);
        return;
    }

    int count = 0;
    if (!parse_int(text, 1, INT_MAX, &count)) {
        gui_post_log(LOG_SERVER, "Enter a positive number");
        return;
    }

    int remaining = MAX_SUB_SERVERS - app.num_sub_servers;
    int port_remaining = SUB_PORT_MAX - SUB_PORT_BASE + 1 - app.num_sub_servers;

    if (count > remaining) count = remaining;
    if (count > port_remaining) count = port_remaining;

    if (count <= 0) {
        gui_post_log(LOG_SERVER,
            "No more ports available (max %d, range %d\xe2\x80\x93%d)",
            MAX_SUB_SERVERS, SUB_PORT_BASE, SUB_PORT_MAX);
        return;
    }

    gui_post_log(LOG_SERVER, "Starting batch: %d sub-servers...", count);

    int added = storage_add_subservers_batch(count, LOG_SERVER);

    gui_post_log(LOG_SERVER, "Batch result: %d/%d sub-servers started",
        added, count);

    gtk_entry_set_text(GTK_ENTRY(app.server_batch_entry), "");
    refresh_sub_list();
    update_stats();
}

GtkWidget *gui_build_server_page(void)
{
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_container_set_border_width(GTK_CONTAINER(page), 20);

    char desc_text[256];
    snprintf(desc_text, sizeof(desc_text),
        "Main server (port %d) with up to %d sub-servers (ports %d\xe2\x80\x93%d)",
        SERVER_PORT, MAX_SUB_SERVERS, SUB_PORT_BASE, SUB_PORT_MAX);
    gtk_box_pack_start(GTK_BOX(page),
        vx_page_header_new(
            "Distributed Storage Server",
            desc_text,
            vx_crypto_badge_new("Multi-Tor", VX_BADGE_GREEN)),
        FALSE, FALSE, 0);

    /* Frosted Floating Dock (18px outer, 5px pad, 4px gap -> 13px inner caps) */
    GtkWidget *btn_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *srv_dock = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(srv_dock), "vx-floating-dock");

    app.server_start_btn = vx_icon_btn_new(
        "media-playback-start-symbolic", "Start Server", "vx-cap-green");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.server_start_btn), "vx-pill-inner-cap");
    app.server_stop_btn = vx_icon_btn_new(
        "media-playback-stop-symbolic", "Stop", "vx-cap-crimson");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.server_stop_btn), "vx-pill-inner-cap");
    GtkWidget *ref_btn = vx_icon_btn_new(
        "view-refresh-symbolic", "Refresh", "vx-cap-white");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(ref_btn), "vx-pill-inner-cap");
    gtk_widget_set_sensitive(app.server_stop_btn, FALSE);

    g_signal_connect(app.server_start_btn, "clicked", G_CALLBACK(on_start), NULL);
    g_signal_connect(app.server_stop_btn, "clicked", G_CALLBACK(on_stop), NULL);
    g_signal_connect(ref_btn, "clicked", G_CALLBACK(on_refresh), NULL);

    gtk_box_pack_start(GTK_BOX(srv_dock), app.server_start_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(srv_dock), app.server_stop_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(btn_bar), srv_dock, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(btn_bar), ref_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(page), btn_bar, FALSE, FALSE, 0);

    GtkWidget *sub_frame = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(sub_frame), "status-box");

    GtkWidget *sub_title = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(sub_title),
        "<b>Sub-Server Management</b>");
    gtk_widget_set_halign(sub_title, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(sub_frame), sub_title, FALSE, FALSE, 0);

    char range_text[256];
    snprintf(range_text, sizeof(range_text),
        "Distribute chunks across sub-servers. Port range: %d\xe2\x80\x93%d (max %d servers)",
        SUB_PORT_BASE, SUB_PORT_MAX, MAX_SUB_SERVERS);
    GtkWidget *sub_desc = gtk_label_new(range_text);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(sub_desc), "dim-text");
    gtk_widget_set_halign(sub_desc, GTK_ALIGN_START);
    gtk_label_set_line_wrap(GTK_LABEL(sub_desc), TRUE);
    gtk_box_pack_start(GTK_BOX(sub_frame), sub_desc, FALSE, FALSE, 0);

    GtkWidget *single_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);

    GtkWidget *port_lbl = gtk_label_new("Port:");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(port_lbl), "dim-text");
    gtk_box_pack_start(GTK_BOX(single_row), port_lbl, FALSE, FALSE, 0);

    app.server_subserver_entry = gtk_entry_new();
    char ph[64];
    snprintf(ph, sizeof(ph), "%d\xe2\x80\x93%d", SUB_PORT_BASE, SUB_PORT_MAX);
    gtk_entry_set_placeholder_text(GTK_ENTRY(app.server_subserver_entry), ph);
    gtk_entry_set_width_chars(GTK_ENTRY(app.server_subserver_entry), 8);
    gtk_entry_set_max_length(GTK_ENTRY(app.server_subserver_entry), 6);
    gtk_box_pack_start(GTK_BOX(single_row),
        app.server_subserver_entry, FALSE, FALSE, 0);

    app.server_add_sub_btn = mkbtn("Add", "sec-btn");
    g_signal_connect(app.server_add_sub_btn, "clicked",
        G_CALLBACK(on_add_sub), NULL);
    gtk_box_pack_start(GTK_BOX(single_row),
        app.server_add_sub_btn, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(single_row),
        gtk_separator_new(GTK_ORIENTATION_VERTICAL), FALSE, FALSE, 4);

    GtkWidget *batch_lbl = gtk_label_new("Batch:");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(batch_lbl), "dim-text");
    gtk_box_pack_start(GTK_BOX(single_row), batch_lbl, FALSE, FALSE, 0);

    app.server_batch_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app.server_batch_entry), "e.g., 10");
    gtk_entry_set_width_chars(GTK_ENTRY(app.server_batch_entry), 6);
    gtk_entry_set_max_length(GTK_ENTRY(app.server_batch_entry), 6);
    gtk_box_pack_start(GTK_BOX(single_row),
        app.server_batch_entry, FALSE, FALSE, 0);

    app.server_batch_btn = vx_icon_btn_new(
        "list-add-symbolic", "Add Multiple", "vx-cap-white");
    g_signal_connect(app.server_batch_btn, "clicked",
        G_CALLBACK(on_batch_add), NULL);
    gtk_box_pack_start(GTK_BOX(single_row),
        app.server_batch_btn, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(sub_frame), single_row, FALSE, FALSE, 0);

    GtkWidget *tor_sep = gtk_separator_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_box_pack_start(GTK_BOX(sub_frame), tor_sep, FALSE, FALSE, 4);

    GtkWidget *tor_title = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(tor_title),
        "<b>Independent Tor Per Sub-Server</b>");
    gtk_widget_set_halign(tor_title, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(sub_frame), tor_title, FALSE, FALSE, 0);

    GtkWidget *tor_desc = gtk_label_new(
        "Each sub-server gets its own .onion address. "
        "Chunks travel through independent Tor circuits.");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(tor_desc), "dim-text");
    gtk_widget_set_halign(tor_desc, GTK_ALIGN_START);
    gtk_label_set_line_wrap(GTK_LABEL(tor_desc), TRUE);
    gtk_box_pack_start(GTK_BOX(sub_frame), tor_desc, FALSE, FALSE, 0);

    GtkWidget *tor_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);

    GtkWidget *tor_lbl = gtk_label_new("Tor instances:");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(tor_lbl), "dim-text");
    gtk_box_pack_start(GTK_BOX(tor_row), tor_lbl, FALSE, FALSE, 0);

    app.server_tor_count_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(
        GTK_ENTRY(app.server_tor_count_entry), "e.g. 8");
    gtk_entry_set_width_chars(
        GTK_ENTRY(app.server_tor_count_entry), 6);
    gtk_entry_set_max_length(
        GTK_ENTRY(app.server_tor_count_entry), 6);
    gtk_box_pack_start(GTK_BOX(tor_row),
        app.server_tor_count_entry, FALSE, FALSE, 0);

    /* Recessed stone bezel: Deep Ink Start Tor + Crimson Stop All Tor (keeps 1 green CTA on page) */
    GtkWidget *tor_bezel = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 3);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(tor_bezel), "vx-bezel-group");

    app.server_tor_start_btn = vx_icon_btn_new(
        "media-playback-start-symbolic", "Start Tor Services", "vx-cap-ink");
    g_signal_connect(app.server_tor_start_btn, "clicked",
        G_CALLBACK(on_start_tor_subs), NULL);

    app.server_tor_stop_btn = vx_icon_btn_new(
        "media-playback-stop-symbolic", "Stop All Tor", "vx-cap-crimson");
    g_signal_connect(app.server_tor_stop_btn, "clicked",
        G_CALLBACK(on_stop_tor_subs), NULL);

    gtk_box_pack_start(GTK_BOX(tor_bezel), app.server_tor_start_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(tor_bezel), app.server_tor_stop_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(tor_row), tor_bezel, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(sub_frame), tor_row, FALSE, FALSE, 0);

    app.server_sub_store = gtk_list_store_new(SUBCOL_NUM,
        G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
        G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);

    app.server_sub_list = gtk_tree_view_new_with_model(
        GTK_TREE_MODEL(app.server_sub_store));
    g_object_unref(app.server_sub_store);

    GtkCellRenderer *sub_tx = gtk_cell_renderer_text_new();

    gtk_tree_view_append_column(GTK_TREE_VIEW(app.server_sub_list),
        gtk_tree_view_column_new_with_attributes(
            "#", sub_tx, "text", SUBCOL_INDEX, NULL));

    gtk_tree_view_append_column(GTK_TREE_VIEW(app.server_sub_list),
        gtk_tree_view_column_new_with_attributes(
            "Port", gtk_cell_renderer_text_new(),
            "text", SUBCOL_PORT, NULL));

    GtkTreeViewColumn *onion_col =
        gtk_tree_view_column_new_with_attributes(
            ".onion Address", gtk_cell_renderer_text_new(),
            "text", SUBCOL_ONION, NULL);
    gtk_tree_view_column_set_expand(onion_col, TRUE);
    gtk_tree_view_append_column(
        GTK_TREE_VIEW(app.server_sub_list), onion_col);

    gtk_tree_view_append_column(GTK_TREE_VIEW(app.server_sub_list),
        gtk_tree_view_column_new_with_attributes(
            "Status", gtk_cell_renderer_text_new(),
            "text", SUBCOL_STATUS, NULL));

    gtk_tree_view_append_column(GTK_TREE_VIEW(app.server_sub_list),
        gtk_tree_view_column_new_with_attributes(
            "Chunks", gtk_cell_renderer_text_new(),
            "text", SUBCOL_CHUNKS, NULL));

    gtk_tree_view_append_column(GTK_TREE_VIEW(app.server_sub_list),
        gtk_tree_view_column_new_with_attributes(
            "Active", gtk_cell_renderer_text_new(),
            "text", SUBCOL_ENABLED, NULL));

    GtkWidget *sub_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sub_scroll),
        GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_min_content_height(
        GTK_SCROLLED_WINDOW(sub_scroll), 120);
    gtk_container_add(GTK_CONTAINER(sub_scroll), app.server_sub_list);
    gtk_box_pack_start(GTK_BOX(sub_frame), sub_scroll, FALSE, FALSE, 0);

    app.server_stats_label = gtk_label_new(
        "Sub-servers: 0 | Files: 0 | Up: 0 | Down: 0");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.server_stats_label),
        "circuit-label");
    gtk_widget_set_halign(app.server_stats_label, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(sub_frame),
        app.server_stats_label, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(page), sub_frame, FALSE, FALSE, 0);

    app.server_onion_frame = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.server_onion_frame), "status-box");

    GtkWidget *onion_hdr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_pack_start(GTK_BOX(onion_hdr),
        gtk_label_new("*"), FALSE, FALSE, 0);
    GtkWidget *onion_t = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(onion_t), "<b>Tor Onion Service</b>");
    gtk_box_pack_start(GTK_BOX(onion_hdr), onion_t, FALSE, FALSE, 0);

    app.server_onion_status = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(app.server_onion_status),
        "<span color='#707090'>Offline</span>");
    gtk_widget_set_halign(app.server_onion_status, GTK_ALIGN_END);
    gtk_widget_set_hexpand(app.server_onion_status, TRUE);
    gtk_box_pack_end(GTK_BOX(onion_hdr),
        app.server_onion_status, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(app.server_onion_frame),
        onion_hdr, FALSE, FALSE, 0);

    GtkWidget *onion_addr_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    app.server_onion_label = gtk_label_new("Not running");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.server_onion_label), "addr-lbl");
    gtk_label_set_selectable(GTK_LABEL(app.server_onion_label), TRUE);
    gtk_widget_set_hexpand(app.server_onion_label, TRUE);

    app.server_onion_copy_btn = vx_copy_cap_new(
        "Copy .onion", FALSE, G_CALLBACK(on_copy_onion), NULL);

    gtk_box_pack_start(GTK_BOX(onion_addr_row),
        app.server_onion_label, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(onion_addr_row),
        app.server_onion_copy_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(app.server_onion_frame),
        onion_addr_row, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(page),
        app.server_onion_frame, FALSE, FALSE, 0);

    app.server_files_store = gtk_list_store_new(NUM_COLS,
        G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
        G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    app.server_files_list = gtk_tree_view_new_with_model(
        GTK_TREE_MODEL(app.server_files_store));
    g_object_unref(app.server_files_store);

    GtkCellRenderer *px = gtk_cell_renderer_pixbuf_new();
    gtk_tree_view_append_column(GTK_TREE_VIEW(app.server_files_list),
        gtk_tree_view_column_new_with_attributes(
            "", px, "icon-name", COL_ICON, NULL));
    GtkCellRenderer *tx = gtk_cell_renderer_text_new();
    GtkTreeViewColumn *nc =
        gtk_tree_view_column_new_with_attributes(
            "File", tx, "text", COL_NAME, NULL);
    gtk_tree_view_column_set_expand(nc, TRUE);
    gtk_tree_view_append_column(
        GTK_TREE_VIEW(app.server_files_list), nc);
    gtk_tree_view_append_column(GTK_TREE_VIEW(app.server_files_list),
        gtk_tree_view_column_new_with_attributes(
            "Size", gtk_cell_renderer_text_new(),
            "text", COL_SIZE, NULL));
    gtk_tree_view_append_column(GTK_TREE_VIEW(app.server_files_list),
        gtk_tree_view_column_new_with_attributes(
            "Chunks", gtk_cell_renderer_text_new(),
            "text", COL_PATH, NULL));
    gtk_tree_view_append_column(GTK_TREE_VIEW(app.server_files_list),
        gtk_tree_view_column_new_with_attributes(
            "ID", gtk_cell_renderer_text_new(),
            "text", COL_ID, NULL));

    GtkWidget *fscroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(fscroll),
        GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(fscroll), app.server_files_list);
    gtk_widget_set_vexpand(fscroll, TRUE);
    gtk_box_pack_start(GTK_BOX(page), fscroll, TRUE, TRUE, 0);

    GtkWidget *outer = gtk_scrolled_window_new(NULL, NULL);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(outer), "vx-plain-scroll");
    gtk_scrolled_window_set_policy(
        GTK_SCROLLED_WINDOW(outer),
        GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(outer), page);
    return outer;
}