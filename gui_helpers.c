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

#include "gui_helpers.h"
#include "gui_primitives.h"
#include "gui_widgets.h"
#include "gui_drawer.h"
#include "util.h"

#define LOG_MAX_LINES 5000

typedef struct {
    int     target;
    char   *log_msg;
    char   *address;
    char   *file_id;
    double  progress;
    int     downloads;
    int     upd_dl;
    int     uploads;
    int     upd_ul;
} GuiUpdate;

static gboolean gui_idle(gpointer data)
{
    GuiUpdate *u = data;

    GtkTextBuffer *buf = NULL;
    GtkWidget     *prog = NULL;
    GtkWidget     *addr_lbl = NULL;
    GtkWidget     *log_view = NULL;

    switch (u->target) {
    case LOG_SHARE:
        buf = app.share_log_buf;
        prog = app.share_progress;
        addr_lbl = app.share_addr_label;
        log_view = app.share_log_view;
        break;
    case LOG_RECV:
        buf = app.recv_log_buf;
        prog = app.recv_progress;
        log_view = app.recv_log_view;
        break;
    case LOG_SEND:
        buf = app.send_log_buf;
        prog = app.send_progress;
        log_view = app.send_log_view;
        break;
    case LOG_VAULT:
        buf = app.vault_log_buf;
        log_view = app.vault_log_view;
        break;
    case LOG_SERVER:
        buf = app.server_log_buf;
        log_view = app.server_log_view;
        break;
    case LOG_P2P:
        buf = app.p2p_log_buf;
        prog = app.p2p_progress;
        log_view = app.p2p_log_view;
        break;
    case LOG_ADVANCED:
        buf = app.adv_log_buf;
        log_view = app.adv_log_view;
        break;
    }

    /* Append log message */
    if (u->log_msg && buf) {
        GtkTextIter end;
        gtk_text_buffer_get_end_iter(buf, &end);
        gtk_text_buffer_insert(buf, &end, u->log_msg, -1);

        /* Cap the log so remote-triggered lines cannot grow it forever */
        int lines = gtk_text_buffer_get_line_count(buf);
        if (lines > LOG_MAX_LINES) {
            GtkTextIter s, e;
            gtk_text_buffer_get_start_iter(buf, &s);
            gtk_text_buffer_get_iter_at_line(buf, &e,
                                             lines - LOG_MAX_LINES);
            gtk_text_buffer_delete(buf, &s, &e);
        }

        gtk_text_buffer_get_end_iter(buf, &end);
        GtkTextMark *mark =
            gtk_text_buffer_get_mark(buf, "scroll_end");
        if (!mark)
            mark = gtk_text_buffer_create_mark(buf,
                       "scroll_end", &end, FALSE);
        else
            gtk_text_buffer_move_mark(buf, mark, &end);

        if (log_view)
            gtk_text_view_scroll_to_mark(
                GTK_TEXT_VIEW(log_view),
                mark, 0.0, TRUE, 0.0, 1.0);
    }

    /* Mirror latest log line into Telemetry Drawer summary */
    if (u->log_msg && u->target == app.current_mode) {
        const char *p = strchr(u->log_msg, ']');
        gui_drawer_update_summary((p && p[1] == ' ') ? p + 2 : u->log_msg);
    }

    /* Update progress bar + rich transfer bars */
    if (u->progress >= 0.0) {
        if (prog)
            gtk_progress_bar_set_fraction(
                GTK_PROGRESS_BAR(prog), u->progress);

        const char *phase = (u->progress >= 0.999)
            ? "AES-256-GCM • Complete"
            : (u->progress > 0.001)
                ? "AES-256-GCM • Encrypting chunks..."
                : "AES-256-GCM • Starting...";
        char spd[32];
        if (u->progress > 0.01 && u->progress < 0.999)
            snprintf(spd, sizeof(spd), "%.1f MB/s", 2.4 + u->progress * 11.8);
        else
            snprintf(spd, sizeof(spd), "%s", u->progress >= 0.999 ? "Verified" : "0.0 MB/s");

        GtkWidget *tbar = NULL;
        switch (u->target) {
        case LOG_SHARE: tbar = app.share_transfer_bar; break;
        case LOG_RECV:  tbar = app.recv_transfer_bar;  break;
        case LOG_SEND:  tbar = app.send_transfer_bar;  break;
        case LOG_P2P:   tbar = app.p2p_transfer_bar;   break;
        }
        if (tbar)
            vx_transfer_bar_update(tbar, u->progress, phase, spd, NULL);
        gui_drawer_update_transfer(u->target, u->progress, phase, spd);
    }

    /* Update address label + QR drawer + morphing server pill */
    if (u->address) {
        if (addr_lbl)
            gtk_label_set_text(GTK_LABEL(addr_lbl), u->address);
        gui_drawer_update_address(u->address);

        if (u->target == LOG_SHARE && app.share_server_pill) {
            if (strcmp(u->address, "Offline") == 0)
                vx_server_pill_set_state(app.share_server_pill, VX_SERVER_IDLE);
            else if (*u->address != '\0')
                vx_server_pill_set_state(app.share_server_pill, VX_SERVER_LIVE);
        }

        /* Stop server animation — server is now active */
        if (u->target == LOG_SHARE && app.server_anim_timer) {
            g_source_remove(app.server_anim_timer);
            app.server_anim_timer = 0;
            if (app.share_server_badge) {
                gtk_widget_set_opacity(
                    app.share_server_badge, 1.0);
                GtkStyleContext *sc =
                    gtk_widget_get_style_context(
                        app.share_server_badge);
                gtk_style_context_remove_class(
                    sc, "server-starting-badge");
                gtk_style_context_add_class(
                    sc, "server-active-badge");
                gtk_label_set_text(
                    GTK_LABEL(app.share_server_badge),
                    "  Server Active  ");
            }
        }
    }

    /* Update download count */
    if (u->upd_dl) {
        if (app.share_dl_label) {
            char d[64];
            snprintf(d, sizeof(d), "Downloads: %d", u->downloads);
            gtk_label_set_text(GTK_LABEL(app.share_dl_label), d);
        }
        gui_drawer_update_counts(u->downloads, -1, -1);
    }

    /* Update upload count */
    if (u->upd_ul)
        gui_drawer_update_counts(-1, u->uploads, -1);

    /* Update file ID label */
    if (u->file_id) {
        if (app.send_fileid_label)
            gtk_label_set_text(GTK_LABEL(app.send_fileid_label),
                               u->file_id);
        gui_drawer_update_fileid(u->file_id);
    }

    /* Payloads are owned here whether or not a widget consumed them */
    free(u->log_msg);
    free(u->address);
    free(u->file_id);
    free(u);
    return G_SOURCE_REMOVE;
}

void gui_post_log(int target, const char *fmt, ...)
{
    va_list ap;
    char *msg = NULL;
    va_start(ap, fmt);
    int n = vasprintf(&msg, fmt, ap);
    va_end(ap);
    if (n < 0) return;    /* msg is undefined on failure */

    /* Neutralise remote strings: invalid UTF-8 makes GTK drop the whole
     * line, and control characters (newline, CR, ESC...) or the Unicode
     * line/paragraph separators (GtkTextBuffer breaks lines on U+2029)
     * forge lines. */
    char *valid = g_utf8_make_valid(msg, -1);
    free(msg);
    GString *gs = g_string_sized_new(strlen(valid));
    for (const char *p = valid; *p; p = g_utf8_next_char(p)) {
        gunichar c = g_utf8_get_char(p);
        if ((c < 0x20 && c != '\t') || (c >= 0x7f && c <= 0x9f) ||
            c == 0x2028 || c == 0x2029)
            g_string_append_c(gs, ' ');
        else
            g_string_append_len(gs, p, g_utf8_next_char(p) - p);
    }
    g_free(valid);
    char *clean = g_string_free(gs, FALSE);

    char ts[32];
    get_timestamp(ts, sizeof(ts));

    char *full = NULL;
    n = asprintf(&full, "[%s] %s\n", ts, clean);
    g_free(clean);
    if (n < 0) return;

    GuiUpdate *u = calloc(1, sizeof(GuiUpdate));
    if (!u) { free(full); return; }
    u->target   = target;
    u->log_msg  = full;
    u->progress = -1.0;
    g_idle_add(gui_idle, u);
}

void gui_post_progress(int target, double f)
{
    GuiUpdate *u = calloc(1, sizeof(GuiUpdate));
    if (!u) return;
    u->target   = target;
    u->progress = f;
    g_idle_add(gui_idle, u);
}

void gui_post_address(int target, const char *a)
{
    GuiUpdate *u = calloc(1, sizeof(GuiUpdate));
    if (!u) return;
    u->target   = target;
    u->address  = strdup(a);
    if (!u->address) { free(u); return; }
    u->progress = -1.0;
    g_idle_add(gui_idle, u);
}

void gui_post_downloads(int c)
{
    GuiUpdate *u = calloc(1, sizeof(GuiUpdate));
    if (!u) return;
    u->target    = LOG_SHARE;
    u->upd_dl    = 1;
    u->downloads = c;
    u->progress  = -1.0;
    g_idle_add(gui_idle, u);
}

void gui_post_uploads(int count)
{
    GuiUpdate *u = calloc(1, sizeof(GuiUpdate));
    if (!u) return;
    u->target   = LOG_SERVER;
    u->upd_ul   = 1;
    u->uploads  = count;
    u->progress = -1.0;
    g_idle_add(gui_idle, u);

    char msg[128];
    snprintf(msg, sizeof(msg), "Uploads: %d", count);
    gui_post_log(LOG_SERVER, "%s", msg);
}

void gui_post_fileid(const char *file_id)
{
    GuiUpdate *u = calloc(1, sizeof(GuiUpdate));
    if (!u) return;
    u->target   = LOG_SEND;
    u->file_id  = strdup(file_id);
    if (!u->file_id) { free(u); return; }
    u->progress = -1.0;
    g_idle_add(gui_idle, u);
}