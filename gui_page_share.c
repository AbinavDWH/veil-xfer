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

#include "gui_page_share.h"
#include "gui_helpers.h"
#include "gui_primitives.h"
#include "gui_widgets.h"
#include "gui_drawer.h"
#include "server.h"
#include "filelist.h"
#include "util.h"

#include <dirent.h>

/* Track selected paths for the Floating Selection Dock */
static GHashTable *selected_paths = NULL;

static void ensure_selected_set(void)
{
    if (!selected_paths)
        selected_paths = g_hash_table_new_full(
            g_str_hash, g_str_equal, g_free, NULL);
}

static void update_selection_dock(void)
{
    ensure_selected_set();
    int total = 0;
    pthread_mutex_lock(&app.file_mutex);
    total = app.file_count;
    pthread_mutex_unlock(&app.file_mutex);

    /* Prune stale selections not in queue */
    GHashTableIter iter;
    gpointer key;
    GList *stale = NULL;
    g_hash_table_iter_init(&iter, selected_paths);
    while (g_hash_table_iter_next(&iter, &key, NULL)) {
        const char *kp = key;
        int found = 0;
        pthread_mutex_lock(&app.file_mutex);
        for (int i = 0; i < app.file_count; i++) {
            if (strcmp(app.files[i].path, kp) == 0) {
                found = 1;
                break;
            }
        }
        pthread_mutex_unlock(&app.file_mutex);
        if (!found) stale = g_list_prepend(stale, g_strdup(kp));
    }
    for (GList *l = stale; l; l = l->next) {
        g_hash_table_remove(selected_paths, l->data);
        g_free(l->data);
    }
    g_list_free(stale);

    int sel_count = (int)g_hash_table_size(selected_paths);
    vx_selection_dock_update(app.share_selection_dock, sel_count, total);
}

/* ── Hover-reveal delete button handlers ───────────────────── */

static gboolean on_row_enter(GtkWidget *w, GdkEventCrossing *e, gpointer data)
{
    (void)w; (void)e;
    GtkWidget *rev = data;
    if (GTK_IS_REVEALER(rev))
        gtk_revealer_set_reveal_child(GTK_REVEALER(rev), TRUE);
    return FALSE;
}

static gboolean on_row_leave(GtkWidget *w, GdkEventCrossing *e, gpointer data)
{
    (void)w;
    if (e->detail == GDK_NOTIFY_INFERIOR) return FALSE;
    GtkWidget *rev = data;
    if (GTK_IS_REVEALER(rev))
        gtk_revealer_set_reveal_child(GTK_REVEALER(rev), FALSE);
    return FALSE;
}

static void on_row_delete_clicked(GtkButton *b, gpointer data)
{
    (void)b;
    const char *path = data;
    if (!path) return;
    ensure_selected_set();
    g_hash_table_remove(selected_paths, path);
    filelist_remove(path);
    filelist_refresh_view();
}

static void on_row_check_toggled(GtkToggleButton *tb, gpointer data)
{
    const char *path = data;
    if (!path) return;
    ensure_selected_set();
    if (gtk_toggle_button_get_active(tb))
        g_hash_table_insert(selected_paths, g_strdup(path), GINT_TO_POINTER(1));
    else
        g_hash_table_remove(selected_paths, path);
    update_selection_dock();
}

/* ── Queue Builders (List + Grid views) ────────────────────── */

static GtkWidget *make_queue_list_row(const FileItem *fi)
{
    GtkWidget *eb = gtk_event_box_new();
    gtk_widget_add_events(eb, GDK_ENTER_NOTIFY_MASK | GDK_LEAVE_NOTIFY_MASK);
    gtk_event_box_set_visible_window(GTK_EVENT_BOX(eb), TRUE);

    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(row), "vx-queue-row");

    char *path_copy = g_strdup(fi->path);
    g_object_set_data_full(G_OBJECT(eb), "vx-path", path_copy, g_free);

    /* Multi-select checkbox */
    ensure_selected_set();
    GtkWidget *chk = gtk_check_button_new();
    gtk_toggle_button_set_active(
        GTK_TOGGLE_BUTTON(chk),
        g_hash_table_contains(selected_paths, fi->path));
    g_signal_connect(chk, "toggled",
                     G_CALLBACK(on_row_check_toggled), path_copy);
    gtk_box_pack_start(GTK_BOX(row), chk, FALSE, FALSE, 0);

    /* File-type icon */
    GtkWidget *ic = gtk_image_new_from_icon_name(
        vx_file_icon_name(fi->name, fi->is_dir),
        GTK_ICON_SIZE_LARGE_TOOLBAR);
    gtk_box_pack_start(GTK_BOX(row), ic, FALSE, FALSE, 0);

    /* Name + chunk metadata */
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 1);
    GtkWidget *name_lbl = gtk_label_new(fi->name);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(name_lbl), "vx-queue-name");
    gtk_widget_set_halign(name_lbl, GTK_ALIGN_START);
    gtk_label_set_ellipsize(GTK_LABEL(name_lbl), PANGO_ELLIPSIZE_MIDDLE);

    size_t chunks = (fi->size + CHUNK_SIZE - 1) / CHUNK_SIZE;
    if (chunks == 0) chunks = 1;
    char meta[128];
    snprintf(meta, sizeof(meta), "%zu %s • 512KB AES-256-GCM",
             chunks, chunks == 1 ? "chunk" : "chunks");
    GtkWidget *meta_lbl = gtk_label_new(meta);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(meta_lbl), "vx-queue-meta");
    gtk_widget_set_halign(meta_lbl, GTK_ALIGN_START);

    gtk_box_pack_start(GTK_BOX(vbox), name_lbl, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(vbox), meta_lbl, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), vbox, TRUE, TRUE, 0);

    /* Tabular file size */
    char sz[64];
    human_size(fi->size, sz, sizeof(sz));
    GtkWidget *sz_lbl = gtk_label_new(sz);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(sz_lbl), "vx-queue-size");
    gtk_widget_set_halign(sz_lbl, GTK_ALIGN_END);
    gtk_widget_set_size_request(sz_lbl, 78, -1);
    gtk_box_pack_start(GTK_BOX(row), sz_lbl, FALSE, FALSE, 4);

    /* Individual Encryption Status Badge */
    GtkWidget *badge = vx_crypto_badge_new(
        app.server_running ? "Encrypted" : "Queued",
        app.server_running ? VX_BADGE_GREEN : VX_BADGE_NEUTRAL);
    gtk_box_pack_start(GTK_BOX(row), badge, FALSE, FALSE, 4);

    /* Hover-reveal delete button */
    GtkWidget *del_rev = gtk_revealer_new();
    gtk_revealer_set_transition_type(
        GTK_REVEALER(del_rev), GTK_REVEALER_TRANSITION_TYPE_CROSSFADE);
    gtk_revealer_set_transition_duration(GTK_REVEALER(del_rev), 120);
    gtk_revealer_set_reveal_child(GTK_REVEALER(del_rev), FALSE);

    GtkWidget *del_btn = gtk_button_new();
    gtk_style_context_add_class(
        gtk_widget_get_style_context(del_btn), "vx-row-del-btn");
    gtk_widget_set_tooltip_text(del_btn, "Remove from queue");
    gtk_container_add(GTK_CONTAINER(del_btn),
        gtk_image_new_from_icon_name("window-close-symbolic",
                                     GTK_ICON_SIZE_MENU));
    g_signal_connect(del_btn, "clicked",
                     G_CALLBACK(on_row_delete_clicked), path_copy);
    gtk_container_add(GTK_CONTAINER(del_rev), del_btn);
    gtk_box_pack_start(GTK_BOX(row), del_rev, FALSE, FALSE, 0);

    gtk_container_add(GTK_CONTAINER(eb), row);
    g_signal_connect(eb, "enter-notify-event",
                     G_CALLBACK(on_row_enter), del_rev);
    g_signal_connect(eb, "leave-notify-event",
                     G_CALLBACK(on_row_leave), del_rev);
    return eb;
}

static GtkWidget *make_queue_grid_tile(const FileItem *fi)
{
    GtkWidget *eb = gtk_event_box_new();
    gtk_widget_add_events(eb, GDK_ENTER_NOTIFY_MASK | GDK_LEAVE_NOTIFY_MASK);

    GtkWidget *tile = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(tile), "vx-grid-tile");
    gtk_widget_set_size_request(tile, 172, -1);

    char *path_copy = g_strdup(fi->path);
    g_object_set_data_full(G_OBJECT(eb), "vx-path", path_copy, g_free);

    GtkWidget *top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    GtkWidget *ic = gtk_image_new_from_icon_name(
        vx_file_icon_name(fi->name, fi->is_dir), GTK_ICON_SIZE_DND);
    gtk_box_pack_start(GTK_BOX(top), ic, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(top), gtk_label_new(""), TRUE, TRUE, 0);

    GtkWidget *del_rev = gtk_revealer_new();
    gtk_revealer_set_transition_type(
        GTK_REVEALER(del_rev), GTK_REVEALER_TRANSITION_TYPE_CROSSFADE);
    gtk_revealer_set_reveal_child(GTK_REVEALER(del_rev), FALSE);
    GtkWidget *del_btn = gtk_button_new();
    gtk_style_context_add_class(
        gtk_widget_get_style_context(del_btn), "vx-row-del-btn");
    gtk_container_add(GTK_CONTAINER(del_btn),
        gtk_image_new_from_icon_name("window-close-symbolic",
                                     GTK_ICON_SIZE_MENU));
    g_signal_connect(del_btn, "clicked",
                     G_CALLBACK(on_row_delete_clicked), path_copy);
    gtk_container_add(GTK_CONTAINER(del_rev), del_btn);
    gtk_box_pack_end(GTK_BOX(top), del_rev, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(tile), top, FALSE, FALSE, 0);

    GtkWidget *name_lbl = gtk_label_new(fi->name);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(name_lbl), "vx-queue-name");
    gtk_widget_set_halign(name_lbl, GTK_ALIGN_START);
    gtk_label_set_ellipsize(GTK_LABEL(name_lbl), PANGO_ELLIPSIZE_MIDDLE);
    gtk_label_set_max_width_chars(GTK_LABEL(name_lbl), 19);
    gtk_box_pack_start(GTK_BOX(tile), name_lbl, FALSE, FALSE, 0);

    GtkWidget *bot = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    char sz[64];
    human_size(fi->size, sz, sizeof(sz));
    GtkWidget *sz_lbl = gtk_label_new(sz);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(sz_lbl), "vx-queue-size");
    gtk_box_pack_start(GTK_BOX(bot), sz_lbl, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(bot),
        vx_crypto_badge_new(
            app.server_running ? "Encrypted" : "Queued",
            app.server_running ? VX_BADGE_GREEN : VX_BADGE_NEUTRAL),
        FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(tile), bot, FALSE, FALSE, 0);

    gtk_container_add(GTK_CONTAINER(eb), tile);
    g_signal_connect(eb, "enter-notify-event",
                     G_CALLBACK(on_row_enter), del_rev);
    g_signal_connect(eb, "leave-notify-event",
                     G_CALLBACK(on_row_leave), del_rev);
    return eb;
}

static void clear_container(GtkWidget *container)
{
    GList *children = gtk_container_get_children(GTK_CONTAINER(container));
    for (GList *l = children; l; l = l->next)
        gtk_widget_destroy(GTK_WIDGET(l->data));
    g_list_free(children);
}

void gui_share_refresh_queue(void)
{
    if (!app.share_queue_list || !app.share_grid_flow) return;

    clear_container(app.share_queue_list);
    clear_container(app.share_grid_flow);

    size_t total_bytes = 0;
    pthread_mutex_lock(&app.file_mutex);
    int n = app.file_count;
    for (int i = 0; i < n; i++) {
        total_bytes += app.files[i].size;
        gtk_container_add(GTK_CONTAINER(app.share_queue_list),
                          make_queue_list_row(&app.files[i]));
        gtk_container_add(GTK_CONTAINER(app.share_grid_flow),
                          make_queue_grid_tile(&app.files[i]));
    }
    pthread_mutex_unlock(&app.file_mutex);

    gtk_widget_show_all(app.share_queue_list);
    gtk_widget_show_all(app.share_grid_flow);

    if (app.share_queue_summary_lbl) {
        char sz[64], sum[128];
        human_size(total_bytes, sz, sizeof(sz));
        snprintf(sum, sizeof(sum), "%d %s  •  %s total",
                 n, n == 1 ? "file" : "files", sz);
        gtk_label_set_text(GTK_LABEL(app.share_queue_summary_lbl), sum);
    }

    if (app.share_stage_stack) {
        gtk_stack_set_visible_child_name(
            GTK_STACK(app.share_stage_stack),
            n == 0 ? "empty" : "populated");
    }
    if (app.share_compact_drop_rev) {
        gtk_revealer_set_reveal_child(
            GTK_REVEALER(app.share_compact_drop_rev), n > 0);
    }

    update_selection_dock();
}

void gui_share_sync_server_state(int running)
{
    if (app.share_server_pill) {
        vx_server_pill_set_state(app.share_server_pill,
            running ? VX_SERVER_LIVE : VX_SERVER_IDLE);
    }
    if (app.share_status_box)
        gtk_widget_set_visible(app.share_status_box, running ? TRUE : FALSE);
    gui_share_refresh_queue();
}

/* ── Callbacks ─────────────────────────────────────────────── */

static void on_add_files(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    GtkWidget *d = gtk_file_chooser_dialog_new(
        "Add Files", GTK_WINDOW(app.window),
        GTK_FILE_CHOOSER_ACTION_OPEN,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_Add", GTK_RESPONSE_ACCEPT, NULL);
    gtk_file_chooser_set_select_multiple(GTK_FILE_CHOOSER(d), TRUE);

    if (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT) {
        GSList *files = gtk_file_chooser_get_filenames(GTK_FILE_CHOOSER(d));
        for (GSList *l = files; l; l = l->next) {
            filelist_add((char *)l->data);
            g_free(l->data);
        }
        g_slist_free(files);
        filelist_refresh_view();
    }
    gtk_widget_destroy(d);
}

static void on_add_folder(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    GtkWidget *d = gtk_file_chooser_dialog_new(
        "Add Folder", GTK_WINDOW(app.window),
        GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_Add", GTK_RESPONSE_ACCEPT, NULL);

    if (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT) {
        char *f = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(d));
        if (f) {
            filelist_add_dir(f);
            g_free(f);
        }
        filelist_refresh_view();
    }
    gtk_widget_destroy(d);
}

static void on_paste_clipboard(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    int added = 0;

    char **uris = gtk_clipboard_wait_for_uris(cb);
    if (uris) {
        for (int i = 0; uris[i]; i++) {
            char *path = g_filename_from_uri(uris[i], NULL, NULL);
            if (path) {
                struct stat st;
                if (stat(path, &st) == 0) {
                    if (S_ISDIR(st.st_mode))
                        filelist_add_dir(path);
                    else
                        filelist_add(path);
                    added++;
                }
                g_free(path);
            }
        }
        g_strfreev(uris);
    } else {
        char *text = gtk_clipboard_wait_for_text(cb);
        if (text && *text) {
            char **lines = g_strsplit(text, "\n", -1);
            for (int i = 0; lines[i]; i++) {
                char *p = g_strstrip(lines[i]);
                if (!p || !*p) continue;
                char *resolved = g_str_has_prefix(p, "file://")
                    ? g_filename_from_uri(p, NULL, NULL)
                    : g_strdup(p);
                if (resolved) {
                    struct stat st;
                    if (stat(resolved, &st) == 0) {
                        if (S_ISDIR(st.st_mode))
                            filelist_add_dir(resolved);
                        else
                            filelist_add(resolved);
                        added++;
                    }
                    g_free(resolved);
                }
            }
            g_strfreev(lines);
        }
        g_free(text);
    }

    if (added > 0) {
        filelist_refresh_view();
        gui_post_log(LOG_SHARE, "Added %d item(s) from clipboard", added);
    } else {
        gui_post_log(LOG_SHARE, "No valid local file paths found on clipboard");
    }
}

static void on_open_qr(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    gui_drawer_select_tab(1);
}

static void on_import_vault(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    mkdir_p(VAULT_DIR, 0700);
    GtkWidget *d = gtk_file_chooser_dialog_new(
        "Import Encrypted File from Vault",
        GTK_WINDOW(app.window),
        GTK_FILE_CHOOSER_ACTION_OPEN,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_Import", GTK_RESPONSE_ACCEPT, NULL);
    gtk_file_chooser_set_current_folder(GTK_FILE_CHOOSER(d), VAULT_DIR);
    gtk_file_chooser_set_select_multiple(GTK_FILE_CHOOSER(d), TRUE);

    if (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT) {
        GSList *files = gtk_file_chooser_get_filenames(GTK_FILE_CHOOSER(d));
        for (GSList *l = files; l; l = l->next) {
            filelist_add((char *)l->data);
            g_free(l->data);
        }
        g_slist_free(files);
        filelist_refresh_view();
        gui_post_log(LOG_SHARE, "Imported encrypted file(s) from Vault");
    }
    gtk_widget_destroy(d);
}

static void on_remove(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    ensure_selected_set();

    if (g_hash_table_size(selected_paths) > 0) {
        GList *keys = g_hash_table_get_keys(selected_paths);
        for (GList *l = keys; l; l = l->next)
            filelist_remove((const char *)l->data);
        g_list_free(keys);
        g_hash_table_remove_all(selected_paths);
        filelist_refresh_view();
        return;
    }

    /* Fallback: remove last item if none explicitly checked */
    char last_path[4096] = {0};
    pthread_mutex_lock(&app.file_mutex);
    if (app.file_count > 0)
        strncpy(last_path, app.files[app.file_count - 1].path,
                sizeof(last_path) - 1);
    pthread_mutex_unlock(&app.file_mutex);
    if (last_path[0]) {
        filelist_remove(last_path);
        filelist_refresh_view();
    }
}

static void on_clear(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    ensure_selected_set();
    g_hash_table_remove_all(selected_paths);
    filelist_clear();
    filelist_refresh_view();
}

static void on_start(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    vx_server_pill_set_state(app.share_server_pill, VX_SERVER_STARTING);
    vx_transfer_bar_update(app.share_transfer_bar, 0.15,
                           "AES-256-GCM • Initializing server...",
                           "Starting", NULL);
    gui_drawer_update_transfer(LOG_SHARE, 0.15,
                               "AES-256-GCM • Initializing server...",
                               "Starting");
    gtk_widget_show(app.share_status_box);

    if (server_start(LOG_SHARE) != 0) {
        vx_server_pill_set_state(app.share_server_pill, VX_SERVER_IDLE);
        gtk_widget_hide(app.share_status_box);
        vx_transfer_bar_update(app.share_transfer_bar, 0.0,
                               "AES-256-GCM • Start failed",
                               "Idle", NULL);
        return;
    }

    if (app.share_start_btn) gtk_widget_set_sensitive(app.share_start_btn, FALSE);
    if (app.share_stop_btn)  gtk_widget_set_sensitive(app.share_stop_btn, TRUE);
    vx_transfer_bar_update(app.share_transfer_bar, 1.0,
                           "AES-256-GCM • Server ready", "Online", NULL);
    gui_share_refresh_queue();
}

static void on_stop(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    server_stop(LOG_SHARE);
    vx_server_pill_set_state(app.share_server_pill, VX_SERVER_IDLE);
    if (app.share_start_btn) gtk_widget_set_sensitive(app.share_start_btn, TRUE);
    if (app.share_stop_btn)  gtk_widget_set_sensitive(app.share_stop_btn, FALSE);
    gtk_widget_hide(app.share_status_box);
    vx_transfer_bar_update(app.share_transfer_bar, 0.0,
                           "AES-256-GCM • Ready", "0.0 MB/s", NULL);
    gui_share_refresh_queue();
}

static void on_copy_addr(GtkButton *b, gpointer u)
{
    (void)b; (void)u;
    const char *text = gtk_label_get_text(GTK_LABEL(app.share_addr_label));
    if (text && *text) {
        gtk_clipboard_set_text(
            gtk_clipboard_get(GDK_SELECTION_CLIPBOARD), text, -1);
        vx_server_pill_flash_copied(app.share_server_pill);
        vx_copy_cap_flash(app.share_copy_btn);
        gui_post_log(LOG_SHARE, "Share link copied to clipboard");
    }
}

static void on_drop_uris(char **uris, gpointer u)
{
    (void)u;
    for (int j = 0; uris[j]; j++) {
        char *path = g_filename_from_uri(uris[j], NULL, NULL);
        if (path) {
            struct stat st;
            if (stat(path, &st) == 0) {
                if (S_ISDIR(st.st_mode))
                    filelist_add_dir(path);
                else
                    filelist_add(path);
            }
            g_free(path);
        }
    }
    filelist_refresh_view();
}

static void set_view_mode(int mode)
{
    app.share_view_mode = mode;
    gtk_stack_set_visible_child_name(
        GTK_STACK(app.share_queue_mode_stack),
        mode == 0 ? "list" : "grid");

    GtkStyleContext *lsc =
        gtk_widget_get_style_context(app.share_list_toggle_btn);
    GtkStyleContext *gsc =
        gtk_widget_get_style_context(app.share_grid_toggle_btn);
    if (mode == 0) {
        gtk_style_context_add_class(lsc, "view-toggle-btn-active");
        gtk_style_context_remove_class(gsc, "view-toggle-btn-active");
    } else {
        gtk_style_context_add_class(gsc, "view-toggle-btn-active");
        gtk_style_context_remove_class(lsc, "view-toggle-btn-active");
    }
}

static void on_view_list(GtkButton *b, gpointer u)
{ (void)b; (void)u; set_view_mode(0); }
static void on_view_grid(GtkButton *b, gpointer u)
{ (void)b; (void)u; set_view_mode(1); }

/* ── Build Adaptive Share Workspace ────────────────────────── */

GtkWidget *gui_build_share_page(void)
{
    ensure_selected_set();

    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_set_margin_start(page, 24);
    gtk_widget_set_margin_end(page, 24);
    gtk_widget_set_margin_top(page, 20);
    gtk_widget_set_margin_bottom(page, 18);

    /* View mode toggle (List vs Grid) in header trailing slot */
    GtkWidget *view_grp = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 2);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(view_grp), "view-toggle-group");

    app.share_list_toggle_btn = gtk_button_new();
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.share_list_toggle_btn),
        "view-toggle-btn");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.share_list_toggle_btn),
        "view-toggle-btn-active");
    gtk_container_add(GTK_CONTAINER(app.share_list_toggle_btn),
        gtk_image_new_from_icon_name("view-list-symbolic", GTK_ICON_SIZE_MENU));
    gtk_widget_set_tooltip_text(app.share_list_toggle_btn, "List View");
    g_signal_connect(app.share_list_toggle_btn, "clicked",
                     G_CALLBACK(on_view_list), NULL);

    app.share_grid_toggle_btn = gtk_button_new();
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.share_grid_toggle_btn),
        "view-toggle-btn");
    gtk_container_add(GTK_CONTAINER(app.share_grid_toggle_btn),
        gtk_image_new_from_icon_name("view-grid-symbolic", GTK_ICON_SIZE_MENU));
    gtk_widget_set_tooltip_text(app.share_grid_toggle_btn, "Grid View");
    g_signal_connect(app.share_grid_toggle_btn, "clicked",
                     G_CALLBACK(on_view_grid), NULL);

    gtk_box_pack_start(GTK_BOX(view_grp),
                       app.share_list_toggle_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(view_grp),
                       app.share_grid_toggle_btn, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(page),
        vx_page_header_new(
            "Share Files",
            "End-to-end encrypted file sharing with distributed storage",
            view_grp),
        FALSE, FALSE, 0);

    /* Compound Toolbar: Recessed Stone Bezel | 18px Frosted Floating Dock */
    GtkWidget *toolbar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);

    VxSplitAddCallbacks add_cbs = {
        .on_add_files       = G_CALLBACK(on_add_files),
        .on_add_folder      = G_CALLBACK(on_add_folder),
        .on_paste_clipboard = G_CALLBACK(on_paste_clipboard),
        .on_import_vault    = G_CALLBACK(on_import_vault),
        .user_data          = NULL
    };
    app.share_add_btn = vx_split_add_button_new(&add_cbs);
    gtk_widget_set_valign(app.share_add_btn, GTK_ALIGN_CENTER);
    gtk_box_pack_start(GTK_BOX(toolbar), app.share_add_btn, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(toolbar), gtk_label_new(""), TRUE, TRUE, 0);

    VxServerPillCallbacks pill_cbs = {
        .on_start  = G_CALLBACK(on_start),
        .on_copy   = G_CALLBACK(on_copy_addr),
        .on_qr     = G_CALLBACK(on_open_qr),
        .on_stop   = G_CALLBACK(on_stop),
        .user_data = NULL
    };
    app.share_server_pill = vx_server_pill_new(&pill_cbs);
    gtk_widget_set_valign(app.share_server_pill, GTK_ALIGN_CENTER);
    gtk_box_pack_end(GTK_BOX(toolbar),
                     app.share_server_pill, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(page), toolbar, FALSE, FALSE, 0);

    /* Live Status Bar (revealed when server is active) */
    app.share_status_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.share_status_box), "status-bar");
    gtk_widget_set_no_show_all(app.share_status_box, TRUE);

    app.share_server_badge = gtk_label_new("Server Active");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.share_server_badge),
        "server-active-badge");
    app.share_addr_label = gtk_label_new("Offline");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.share_addr_label), "addr-lbl");
    gtk_label_set_selectable(GTK_LABEL(app.share_addr_label), TRUE);
    gtk_label_set_ellipsize(GTK_LABEL(app.share_addr_label),
                            PANGO_ELLIPSIZE_MIDDLE);
    gtk_widget_set_hexpand(app.share_addr_label, TRUE);

    app.share_copy_btn = vx_copy_cap_new(
        "Copy", FALSE, G_CALLBACK(on_copy_addr), NULL);

    app.share_dl_label = gtk_label_new("Downloads: 0");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.share_dl_label), "dl-label");

    gtk_box_pack_start(GTK_BOX(app.share_status_box),
                       app.share_server_badge, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(app.share_status_box),
                       app.share_addr_label, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(app.share_status_box),
                       app.share_copy_btn, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(app.share_status_box),
                     app.share_dl_label, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(page),
                       app.share_status_box, FALSE, FALSE, 0);

    /* ── Adaptive Stage Overlay (Hero Dropzone <-> File Queue + Floating Dock) ── */
    GtkWidget *overlay = gtk_overlay_new();
    gtk_widget_set_vexpand(overlay, TRUE);

    app.share_stage_stack = gtk_stack_new();
    gtk_stack_set_transition_type(
        GTK_STACK(app.share_stage_stack),
        GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(
        GTK_STACK(app.share_stage_stack), 200);

    /* Backing GtkListStore kept synchronized by filelist.c */
    app.share_store = gtk_list_store_new(
        NUM_COLS,
        G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
        G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    app.share_file_list = gtk_tree_view_new_with_model(
        GTK_TREE_MODEL(app.share_store));
    g_object_unref(app.share_store);
    app.share_file_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_container_add(GTK_CONTAINER(app.share_file_scroll),
                      app.share_file_list);

    /* ── Empty State: Centered Magnetic Dropzone ─────────── */
    GtkWidget *hero_inner = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_valign(hero_inner, GTK_ALIGN_CENTER);
    gtk_widget_set_halign(hero_inner, GTK_ALIGN_CENTER);

    GtkWidget *icon_wrap = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(icon_wrap), "vx-drop-icon-wrap");
    gtk_widget_set_halign(icon_wrap, GTK_ALIGN_CENTER);
    GtkWidget *up_icon = gtk_image_new_from_icon_name(
        "folder-new-symbolic", GTK_ICON_SIZE_DIALOG);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(up_icon), "vx-drop-icon");
    gtk_container_add(GTK_CONTAINER(icon_wrap), up_icon);
    gtk_box_pack_start(GTK_BOX(hero_inner), icon_wrap, FALSE, FALSE, 2);

    app.share_drag_area = gtk_label_new(
        "Drop files or folders to encrypt & share");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.share_drag_area), "vx-drop-title");
    gtk_box_pack_start(GTK_BOX(hero_inner),
                       app.share_drag_area, FALSE, FALSE, 0);

    GtkWidget *hero_sub = gtk_label_new(
        "Supports folders and large files up to 50GB — encrypted locally before transfer");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(hero_sub), "vx-drop-sub");
    gtk_box_pack_start(GTK_BOX(hero_inner), hero_sub, FALSE, FALSE, 0);

    /* Strict color semantics: Tactile White Cap so Start Sharing (Forest Green) stays sole filled CTA */
    GtkWidget *hero_pick = vx_icon_btn_new(
        "list-add-symbolic", "Select Files", "vx-cap-white");
    gtk_widget_set_halign(hero_pick, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(hero_pick, "Browse files to add to encrypted share queue");
    g_signal_connect(hero_pick, "clicked", G_CALLBACK(on_add_files), NULL);
    gtk_box_pack_start(GTK_BOX(hero_inner), hero_pick, FALSE, FALSE, 8);

    GtkWidget *hero_drop = vx_magnetic_dropzone_new(
        hero_inner, FALSE, on_drop_uris, NULL);
    gtk_stack_add_named(GTK_STACK(app.share_stage_stack), hero_drop, "empty");

    /* ── Populated State: Compact Top Ribbon + Queue ─────── */
    GtkWidget *pop_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);

    app.share_compact_drop_rev = gtk_revealer_new();
    gtk_revealer_set_transition_type(
        GTK_REVEALER(app.share_compact_drop_rev),
        GTK_REVEALER_TRANSITION_TYPE_SLIDE_DOWN);
    gtk_revealer_set_transition_duration(
        GTK_REVEALER(app.share_compact_drop_rev), 220);

    GtkWidget *ribbon_inner = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    GtkWidget *r_icon = gtk_image_new_from_icon_name(
        "list-add-symbolic", GTK_ICON_SIZE_MENU);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(r_icon), "vx-drop-icon");
    GtkWidget *r_lbl = gtk_label_new(
        "Drop more files or folders here to add to the encrypted queue");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(r_lbl), "dim-text");
    app.share_queue_summary_lbl = gtk_label_new("0 files");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.share_queue_summary_lbl),
        "crypto-badge");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(app.share_queue_summary_lbl),
        "crypto-badge-green");

    gtk_box_pack_start(GTK_BOX(ribbon_inner), r_icon, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(ribbon_inner), r_lbl, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(ribbon_inner),
                     app.share_queue_summary_lbl, FALSE, FALSE, 0);

    GtkWidget *compact_drop = vx_magnetic_dropzone_new(
        ribbon_inner, TRUE, on_drop_uris, NULL);
    gtk_container_add(GTK_CONTAINER(app.share_compact_drop_rev), compact_drop);
    gtk_box_pack_start(GTK_BOX(pop_box),
                       app.share_compact_drop_rev, FALSE, FALSE, 0);

    /* Structured Queue Card */
    GtkWidget *qcard = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(qcard), "vx-queue-card");
    gtk_widget_set_vexpand(qcard, TRUE);

    GtkWidget *qhdr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(qhdr), "vx-queue-header");
    GtkWidget *qh_name = gtk_label_new("FILE QUEUE");
    gtk_widget_set_halign(qh_name, GTK_ALIGN_START);
    GtkWidget *qh_size = gtk_label_new("SIZE");
    gtk_widget_set_size_request(qh_size, 78, -1);
    gtk_widget_set_halign(qh_size, GTK_ALIGN_END);
    GtkWidget *qh_st = gtk_label_new("ENCRYPTION");
    gtk_widget_set_size_request(qh_st, 96, -1);
    gtk_widget_set_halign(qh_st, GTK_ALIGN_CENTER);
    gtk_box_pack_start(GTK_BOX(qhdr), qh_name, TRUE, TRUE, 28);
    gtk_box_pack_start(GTK_BOX(qhdr), qh_size, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(qhdr), qh_st, FALSE, FALSE, 18);
    gtk_box_pack_start(GTK_BOX(qcard), qhdr, FALSE, FALSE, 0);

    app.share_queue_mode_stack = gtk_stack_new();
    gtk_stack_set_transition_type(
        GTK_STACK(app.share_queue_mode_stack),
        GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(
        GTK_STACK(app.share_queue_mode_stack), 140);

    /* List View */
    GtkWidget *lscroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(lscroll), "vx-plain-scroll");
    gtk_scrolled_window_set_policy(
        GTK_SCROLLED_WINDOW(lscroll),
        GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    app.share_queue_list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(
        GTK_LIST_BOX(app.share_queue_list), GTK_SELECTION_NONE);
    gtk_container_add(GTK_CONTAINER(lscroll), app.share_queue_list);
    gtk_stack_add_named(GTK_STACK(app.share_queue_mode_stack), lscroll, "list");

    /* Grid View */
    GtkWidget *gscroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(gscroll), "vx-plain-scroll");
    gtk_scrolled_window_set_policy(
        GTK_SCROLLED_WINDOW(gscroll),
        GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    app.share_grid_flow = gtk_flow_box_new();
    gtk_flow_box_set_selection_mode(
        GTK_FLOW_BOX(app.share_grid_flow), GTK_SELECTION_NONE);
    gtk_flow_box_set_column_spacing(GTK_FLOW_BOX(app.share_grid_flow), 10);
    gtk_flow_box_set_row_spacing(GTK_FLOW_BOX(app.share_grid_flow), 10);
    gtk_container_set_border_width(GTK_CONTAINER(app.share_grid_flow), 12);
    gtk_container_add(GTK_CONTAINER(gscroll), app.share_grid_flow);
    gtk_stack_add_named(GTK_STACK(app.share_queue_mode_stack), gscroll, "grid");

    gtk_widget_set_vexpand(app.share_queue_mode_stack, TRUE);
    gtk_box_pack_start(GTK_BOX(qcard),
                       app.share_queue_mode_stack, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(pop_box), qcard, TRUE, TRUE, 0);

    gtk_stack_add_named(GTK_STACK(app.share_stage_stack), pop_box, "populated");
    gtk_stack_set_visible_child_name(GTK_STACK(app.share_stage_stack), "empty");

    gtk_container_add(GTK_CONTAINER(overlay), app.share_stage_stack);

    /* Floating Selection Dock (slides up when files are queued/selected) */
    app.share_selection_dock = vx_selection_dock_new(
        G_CALLBACK(on_remove), G_CALLBACK(on_clear), NULL);
    gtk_overlay_add_overlay(GTK_OVERLAY(overlay), app.share_selection_dock);

    gtk_box_pack_start(GTK_BOX(page), overlay, TRUE, TRUE, 0);

    /* Rich Transfer Progress Bar (Track D) */
    app.share_progress = gtk_progress_bar_new(); /* kept for compatibility */
    app.share_transfer_bar = vx_transfer_bar_new();
    gtk_box_pack_start(GTK_BOX(page),
                       app.share_transfer_bar, FALSE, FALSE, 0);

    return page;
}
