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

#include "gui_primitives.h"

#include <math.h>
#include <string.h>
#include <strings.h>

#ifdef HAVE_QRENCODE
#include <qrencode.h>
#endif

/* ── Reduced-motion helper ─────────────────────────────────── */

gboolean vx_animations_enabled(void)
{
    GtkSettings *settings = gtk_settings_get_default();
    if (!settings) return TRUE;
    gboolean enabled = TRUE;
    g_object_get(settings, "gtk-enable-animations", &enabled, NULL);
    return enabled;
}

/* ── CryptoBadge ───────────────────────────────────────────── */

static const char *badge_class_for_tone(VxBadgeTone tone)
{
    switch (tone) {
    case VX_BADGE_GREEN:   return "crypto-badge-green";
    case VX_BADGE_AMBER:   return "crypto-badge-amber";
    case VX_BADGE_RED:     return "crypto-badge-red";
    default:               return "crypto-badge-neutral";
    }
}

GtkWidget *vx_crypto_badge_new(const char *text, VxBadgeTone tone)
{
    GtkWidget *lbl = gtk_label_new(text ? text : "");
    GtkStyleContext *sc = gtk_widget_get_style_context(lbl);
    gtk_style_context_add_class(sc, "crypto-badge");
    gtk_style_context_add_class(sc, badge_class_for_tone(tone));
    gtk_widget_set_valign(lbl, GTK_ALIGN_CENTER);
    return lbl;
}

void vx_crypto_badge_set(GtkWidget *badge, const char *text,
                         VxBadgeTone tone)
{
    if (!badge) return;
    if (text)
        gtk_label_set_text(GTK_LABEL(badge), text);
    GtkStyleContext *sc = gtk_widget_get_style_context(badge);
    gtk_style_context_remove_class(sc, "crypto-badge-green");
    gtk_style_context_remove_class(sc, "crypto-badge-amber");
    gtk_style_context_remove_class(sc, "crypto-badge-red");
    gtk_style_context_remove_class(sc, "crypto-badge-neutral");
    gtk_style_context_add_class(sc, badge_class_for_tone(tone));
}

/* ── StatusPulse (Cairo breathing indicator) ───────────────── */

typedef struct {
    VxPulseState state;
    int          size_px;
    double       phase;
    guint        tick_id;
} VxPulseData;

static void pulse_color(VxPulseState state,
                        double *r, double *g, double *b)
{
    switch (state) {
    case VX_PULSE_READY:
    case VX_PULSE_ACTIVE:
        *r = 0x1E / 255.0; *g = 0x7E / 255.0; *b = 0x34 / 255.0;
        break;
    case VX_PULSE_STARTING:
        *r = 0xEA / 255.0; *g = 0x8C / 255.0; *b = 0x00 / 255.0;
        break;
    case VX_PULSE_ERROR:
        *r = 0xDC / 255.0; *g = 0x26 / 255.0; *b = 0x26 / 255.0;
        break;
    default:
        *r = 0x9C / 255.0; *g = 0xA3 / 255.0; *b = 0xAF / 255.0;
        break;
    }
}

static gboolean pulse_draw(GtkWidget *w, cairo_t *cr, gpointer data)
{
    VxPulseData *pd = data;
    int alloc_w = gtk_widget_get_allocated_width(w);
    int alloc_h = gtk_widget_get_allocated_height(w);
    double cx = alloc_w / 2.0;
    double cy = alloc_h / 2.0;
    double core_r = (double)pd->size_px * 0.28;
    double r, g, b;
    pulse_color(pd->state, &r, &g, &b);

    if (pd->state != VX_PULSE_OFFLINE) {
        double wave = 0.5 + 0.5 * sin(pd->phase);
        double halo_r = core_r * (1.2 + 0.9 * wave);
        double halo_a = (pd->state == VX_PULSE_ACTIVE ||
                         pd->state == VX_PULSE_STARTING)
                        ? (0.34 * (1.0 - 0.55 * wave))
                        : (0.20 * (1.0 - 0.45 * wave));
        cairo_set_source_rgba(cr, r, g, b, halo_a);
        cairo_arc(cr, cx, cy, halo_r, 0, 2.0 * G_PI);
        cairo_fill(cr);
    }

    cairo_set_source_rgba(cr, r, g, b, 1.0);
    cairo_arc(cr, cx, cy, core_r, 0, 2.0 * G_PI);
    cairo_fill(cr);
    return FALSE;
}

static gboolean pulse_tick(gpointer data)
{
    GtkWidget *w = data;
    VxPulseData *pd = g_object_get_data(G_OBJECT(w), "vx-pulse");
    if (!pd) return G_SOURCE_REMOVE;

    if (!vx_animations_enabled() || pd->state == VX_PULSE_OFFLINE)
        return G_SOURCE_CONTINUE;

    double step = (pd->state == VX_PULSE_STARTING) ? 0.24 : 0.11;
    pd->phase += step;
    if (pd->phase > 2.0 * G_PI) pd->phase -= 2.0 * G_PI;
    if (gtk_widget_get_mapped(w))
        gtk_widget_queue_draw(w);
    return G_SOURCE_CONTINUE;
}

static void pulse_destroy(GtkWidget *w, gpointer data)
{
    (void)w;
    VxPulseData *pd = data;
    if (pd->tick_id) {
        g_source_remove(pd->tick_id);
        pd->tick_id = 0;
    }
    g_free(pd);
}

GtkWidget *vx_status_pulse_new(VxPulseState state, int size_px)
{
    if (size_px < 10) size_px = 14;
    GtkWidget *da = gtk_drawing_area_new();
    gtk_widget_set_size_request(da, size_px, size_px);
    gtk_widget_set_valign(da, GTK_ALIGN_CENTER);
    gtk_widget_set_halign(da, GTK_ALIGN_CENTER);

    VxPulseData *pd = g_new0(VxPulseData, 1);
    pd->state   = state;
    pd->size_px = size_px;
    pd->phase   = 0.0;
    g_object_set_data(G_OBJECT(da), "vx-pulse", pd);

    g_signal_connect(da, "draw", G_CALLBACK(pulse_draw), pd);
    g_signal_connect(da, "destroy", G_CALLBACK(pulse_destroy), pd);
    pd->tick_id = g_timeout_add(45, pulse_tick, da);
    return da;
}

void vx_status_pulse_set_state(GtkWidget *pulse, VxPulseState state)
{
    if (!pulse) return;
    VxPulseData *pd = g_object_get_data(G_OBJECT(pulse), "vx-pulse");
    if (!pd) return;
    pd->state = state;
    gtk_widget_queue_draw(pulse);
}

/* ── Button & Layout Helpers ───────────────────────────────── */

GtkWidget *vx_btn_new(const char *label, const char *style_class)
{
    GtkWidget *b = gtk_button_new_with_label(label);
    if (style_class)
        gtk_style_context_add_class(
            gtk_widget_get_style_context(b), style_class);
    return b;
}

GtkWidget *vx_icon_btn_new(const char *icon_name, const char *label,
                           const char *style_class)
{
    GtkWidget *b = gtk_button_new();
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_halign(box, GTK_ALIGN_CENTER);
    if (icon_name) {
        GtkWidget *img = gtk_image_new_from_icon_name(
            icon_name, GTK_ICON_SIZE_MENU);
        gtk_box_pack_start(GTK_BOX(box), img, FALSE, FALSE, 0);
    }
    if (label && *label) {
        GtkWidget *lbl = gtk_label_new(label);
        gtk_box_pack_start(GTK_BOX(box), lbl, FALSE, FALSE, 0);
    }
    gtk_container_add(GTK_CONTAINER(b), box);
    if (style_class)
        gtk_style_context_add_class(
            gtk_widget_get_style_context(b), style_class);
    return b;
}

GtkWidget *vx_page_header_new(const char *title, const char *subtitle,
                              GtkWidget *trailing)
{
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(row), "vx-page-header");

    GtkWidget *left = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    GtkWidget *t = gtk_label_new(title);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(t), "sec-title");
    gtk_widget_set_halign(t, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(left), t, FALSE, FALSE, 0);

    if (subtitle && *subtitle) {
        GtkWidget *s = gtk_label_new(subtitle);
        gtk_style_context_add_class(
            gtk_widget_get_style_context(s), "page-subtitle");
        gtk_widget_set_halign(s, GTK_ALIGN_START);
        gtk_label_set_line_wrap(GTK_LABEL(s), TRUE);
        gtk_box_pack_start(GTK_BOX(left), s, FALSE, FALSE, 0);
    }

    gtk_box_pack_start(GTK_BOX(row), left, TRUE, TRUE, 0);
    if (trailing) {
        gtk_widget_set_valign(trailing, GTK_ALIGN_CENTER);
        gtk_box_pack_end(GTK_BOX(row), trailing, FALSE, FALSE, 0);
    }
    return row;
}

GtkWidget *vx_card_new(int padding_px)
{
    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(card), "vx-card");
    if (padding_px > 0)
        gtk_container_set_border_width(GTK_CONTAINER(card),
                                       (guint)padding_px);
    return card;
}

const char *vx_file_icon_name(const char *filename, int is_dir)
{
    if (is_dir) return "folder-symbolic";
    if (!filename) return "text-x-generic-symbolic";
    const char *dot = strrchr(filename, '.');
    if (!dot) return "text-x-generic-symbolic";
    dot++;

    if (!strcasecmp(dot, "zip") || !strcasecmp(dot, "tar") ||
        !strcasecmp(dot, "gz")  || !strcasecmp(dot, "xz")  ||
        !strcasecmp(dot, "7z")  || !strcasecmp(dot, "rar") ||
        !strcasecmp(dot, "bz2"))
        return "package-x-generic-symbolic";

    if (!strcasecmp(dot, "png") || !strcasecmp(dot, "jpg") ||
        !strcasecmp(dot, "jpeg") || !strcasecmp(dot, "webp") ||
        !strcasecmp(dot, "gif") || !strcasecmp(dot, "svg"))
        return "image-x-generic-symbolic";

    if (!strcasecmp(dot, "mp4") || !strcasecmp(dot, "mkv") ||
        !strcasecmp(dot, "webm") || !strcasecmp(dot, "mov") ||
        !strcasecmp(dot, "avi"))
        return "video-x-generic-symbolic";

    if (!strcasecmp(dot, "mp3") || !strcasecmp(dot, "flac") ||
        !strcasecmp(dot, "wav") || !strcasecmp(dot, "ogg") ||
        !strcasecmp(dot, "m4a"))
        return "audio-x-generic-symbolic";

    if (!strcasecmp(dot, "enc") || !strcasecmp(dot, "pem") ||
        !strcasecmp(dot, "key") || !strcasecmp(dot, "gpg") ||
        !strcasecmp(dot, "asc"))
        return "channel-secure-symbolic";

    if (!strcasecmp(dot, "pdf") || !strcasecmp(dot, "doc") ||
        !strcasecmp(dot, "docx") || !strcasecmp(dot, "odt") ||
        !strcasecmp(dot, "txt") || !strcasecmp(dot, "md"))
        return "x-office-document-symbolic";

    if (!strcasecmp(dot, "c") || !strcasecmp(dot, "h") ||
        !strcasecmp(dot, "py") || !strcasecmp(dot, "js") ||
        !strcasecmp(dot, "ts") || !strcasecmp(dot, "json") ||
        !strcasecmp(dot, "xml") || !strcasecmp(dot, "sh") ||
        !strcasecmp(dot, "rs") || !strcasecmp(dot, "go"))
        return "text-x-script-symbolic";

    return "text-x-generic-symbolic";
}

/* ── Rich Animated Transfer Bar ────────────────────────────── */

typedef struct {
    GtkWidget *pct_lbl;
    GtkWidget *phase_lbl;
    GtkWidget *meta_lbl;
    GtkWidget *track;
    double     fraction;
    double     display_fraction;
    double     shimmer_pos;
    guint      tick_id;
} VxTransferBarData;

static void rounded_rect(cairo_t *cr, double x, double y,
                         double w, double h, double r)
{
    if (w <= 0 || h <= 0) return;
    if (r > h / 2.0) r = h / 2.0;
    if (r > w / 2.0) r = w / 2.0;
    cairo_new_sub_path(cr);
    cairo_arc(cr, x + w - r, y + r, r, -G_PI / 2.0, 0);
    cairo_arc(cr, x + w - r, y + h - r, r, 0, G_PI / 2.0);
    cairo_arc(cr, x + r, y + h - r, r, G_PI / 2.0, G_PI);
    cairo_arc(cr, x + r, y + r, r, G_PI, 3.0 * G_PI / 2.0);
    cairo_close_path(cr);
}

static gboolean transfer_track_draw(GtkWidget *w, cairo_t *cr, gpointer data)
{
    VxTransferBarData *tb = data;
    int alloc_w = gtk_widget_get_allocated_width(w);
    int alloc_h = gtk_widget_get_allocated_height(w);
    if (alloc_w <= 2 || alloc_h <= 2) return FALSE;

    double h = 10.0;
    double y = (alloc_h - h) / 2.0;

    /* Track background (#E5E7EB) */
    rounded_rect(cr, 0, y, alloc_w, h, 5.0);
    cairo_set_source_rgb(cr, 0xE5 / 255.0, 0xE7 / 255.0, 0xEB / 255.0);
    cairo_fill(cr);

    double f = tb->display_fraction;
    if (f < 0.0) f = 0.0;
    if (f > 1.0) f = 1.0;

    double fill_w = alloc_w * f;
    if (fill_w >= 4.0) {
        cairo_save(cr);
        rounded_rect(cr, 0, y, fill_w, h, 5.0);
        cairo_clip(cr);

        /* Primary Forest Green fill (#1E7E34) with subtle bright edge */
        cairo_pattern_t *grad = cairo_pattern_create_linear(0, y, fill_w, y);
        cairo_pattern_add_color_stop_rgb(grad, 0.0,
            0x1E / 255.0, 0x7E / 255.0, 0x34 / 255.0);
        cairo_pattern_add_color_stop_rgb(grad, 1.0,
            0x27 / 255.0, 0x99 / 255.0, 0x42 / 255.0);
        cairo_set_source(cr, grad);
        cairo_paint(cr);
        cairo_pattern_destroy(grad);

        /* Shimmer sweep while actively transferring */
        if (f > 0.01 && f < 0.999 && vx_animations_enabled()) {
            double sx = tb->shimmer_pos * (fill_w + 80.0) - 40.0;
            cairo_pattern_t *shim =
                cairo_pattern_create_linear(sx - 35.0, y, sx + 35.0, y);
            cairo_pattern_add_color_stop_rgba(shim, 0.0, 1, 1, 1, 0.0);
            cairo_pattern_add_color_stop_rgba(shim, 0.5, 1, 1, 1, 0.28);
            cairo_pattern_add_color_stop_rgba(shim, 1.0, 1, 1, 1, 0.0);
            cairo_set_source(cr, shim);
            cairo_paint(cr);
            cairo_pattern_destroy(shim);
        }
        cairo_restore(cr);
    }

    return FALSE;
}

static gboolean transfer_bar_tick(gpointer data)
{
    GtkWidget *root = data;
    VxTransferBarData *tb = g_object_get_data(G_OBJECT(root), "vx-tbar");
    if (!tb) return G_SOURCE_REMOVE;

    gboolean need_draw = FALSE;
    double diff = tb->fraction - tb->display_fraction;
    if (fabs(diff) > 0.001) {
        if (vx_animations_enabled())
            tb->display_fraction += diff * 0.22;
        else
            tb->display_fraction = tb->fraction;
        need_draw = TRUE;
    } else if (tb->display_fraction != tb->fraction) {
        tb->display_fraction = tb->fraction;
        need_draw = TRUE;
    }

    if (tb->fraction > 0.01 && tb->fraction < 0.999 &&
        vx_animations_enabled()) {
        tb->shimmer_pos += 0.025;
        if (tb->shimmer_pos > 1.2) tb->shimmer_pos = 0.0;
        need_draw = TRUE;
    }

    if (need_draw && gtk_widget_get_mapped(tb->track))
        gtk_widget_queue_draw(tb->track);
    return G_SOURCE_CONTINUE;
}

static void transfer_bar_destroy(GtkWidget *w, gpointer data)
{
    (void)w;
    VxTransferBarData *tb = data;
    if (tb->tick_id) {
        g_source_remove(tb->tick_id);
        tb->tick_id = 0;
    }
    g_free(tb);
}

GtkWidget *vx_transfer_bar_new(void)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 5);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(box), "vx-transfer-card");

    VxTransferBarData *tb = g_new0(VxTransferBarData, 1);
    tb->fraction         = 0.0;
    tb->display_fraction = 0.0;
    tb->shimmer_pos      = 0.0;

    GtkWidget *top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    tb->phase_lbl = gtk_label_new("AES-256-GCM • Ready");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(tb->phase_lbl), "vx-transfer-phase");
    gtk_widget_set_halign(tb->phase_lbl, GTK_ALIGN_START);
    gtk_label_set_ellipsize(GTK_LABEL(tb->phase_lbl), PANGO_ELLIPSIZE_END);
    gtk_box_pack_start(GTK_BOX(top), tb->phase_lbl, TRUE, TRUE, 0);

    tb->meta_lbl = gtk_label_new("0.0 MB/s");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(tb->meta_lbl), "vx-transfer-meta");
    gtk_box_pack_end(GTK_BOX(top), tb->meta_lbl, FALSE, FALSE, 0);

    tb->pct_lbl = gtk_label_new("0%");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(tb->pct_lbl), "vx-transfer-pct");
    gtk_box_pack_end(GTK_BOX(top), tb->pct_lbl, FALSE, FALSE, 0);

    tb->track = gtk_drawing_area_new();
    gtk_widget_set_size_request(tb->track, -1, 12);
    g_signal_connect(tb->track, "draw",
                     G_CALLBACK(transfer_track_draw), tb);

    gtk_box_pack_start(GTK_BOX(box), top, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), tb->track, FALSE, FALSE, 0);

    g_object_set_data(G_OBJECT(box), "vx-tbar", tb);
    g_signal_connect(box, "destroy",
                     G_CALLBACK(transfer_bar_destroy), tb);
    tb->tick_id = g_timeout_add(33, transfer_bar_tick, box);
    return box;
}

void vx_transfer_bar_update(GtkWidget *bar, double fraction,
                            const char *phase_text,
                            const char *speed_text,
                            const char *eta_text)
{
    if (!bar) return;
    VxTransferBarData *tb = g_object_get_data(G_OBJECT(bar), "vx-tbar");
    if (!tb) return;

    if (fraction >= 0.0) {
        if (fraction > 1.0) fraction = 1.0;
        tb->fraction = fraction;
        if (!vx_animations_enabled())
            tb->display_fraction = fraction;
        char pct[16];
        snprintf(pct, sizeof(pct), "%d%%", (int)(fraction * 100.0 + 0.5));
        gtk_label_set_text(GTK_LABEL(tb->pct_lbl), pct);
    }

    if (phase_text && *phase_text)
        gtk_label_set_text(GTK_LABEL(tb->phase_lbl), phase_text);

    if (speed_text || eta_text) {
        char meta[128];
        if (speed_text && *speed_text && eta_text && *eta_text)
            snprintf(meta, sizeof(meta), "%s  •  ETA %s",
                     speed_text, eta_text);
        else if (speed_text && *speed_text)
            snprintf(meta, sizeof(meta), "%s", speed_text);
        else if (eta_text && *eta_text)
            snprintf(meta, sizeof(meta), "ETA %s", eta_text);
        else
            meta[0] = '\0';
        gtk_label_set_text(GTK_LABEL(tb->meta_lbl), meta);
    }

    gtk_widget_queue_draw(tb->track);
}

double vx_transfer_bar_get_fraction(GtkWidget *bar)
{
    if (!bar) return 0.0;
    VxTransferBarData *tb = g_object_get_data(G_OBJECT(bar), "vx-tbar");
    return tb ? tb->fraction : 0.0;
}

/* ── QR Code Card Widget ───────────────────────────────────── */

typedef struct {
    char *text;
    int   size_px;
} VxQrData;

static gboolean qr_draw(GtkWidget *w, cairo_t *cr, gpointer data)
{
    VxQrData *qd = data;
    int alloc_w = gtk_widget_get_allocated_width(w);
    int alloc_h = gtk_widget_get_allocated_height(w);
    double side = (double)(alloc_w < alloc_h ? alloc_w : alloc_h);
    double ox = (alloc_w - side) / 2.0;
    double oy = (alloc_h - side) / 2.0;

    /* Crisp white rounded card with #E5E7EB border */
    rounded_rect(cr, ox + 1, oy + 1, side - 2, side - 2, 10.0);
    cairo_set_source_rgb(cr, 1.0, 1.0, 1.0);
    cairo_fill_preserve(cr);
    cairo_set_source_rgb(cr, 0xE5 / 255.0, 0xE7 / 255.0, 0xEB / 255.0);
    cairo_set_line_width(cr, 1.0);
    cairo_stroke(cr);

    if (!qd->text || !*qd->text || strcmp(qd->text, "Offline") == 0) {
        /* Subtle empty-state wireframe grid */
        double pad = side * 0.22;
        double inner = side - 2.0 * pad;
        cairo_set_source_rgba(cr, 0x9C / 255.0, 0xA3 / 255.0,
                              0xAF / 255.0, 0.45);
        double cell = inner / 5.0;
        for (int r = 0; r < 5; r++) {
            for (int c = 0; c < 5; c++) {
                if ((r == 0 || r == 4 || c == 0 || c == 4 ||
                     (r == 2 && c == 2)) && !((r == 0 || r == 4) &&
                     (c == 2))) {
                    rounded_rect(cr,
                        ox + pad + c * cell + 2,
                        oy + pad + r * cell + 2,
                        cell - 4, cell - 4, 2.0);
                    cairo_fill(cr);
                }
            }
        }
        return FALSE;
    }

#ifdef HAVE_QRENCODE
    QRcode *qr = QRcode_encodeString(qd->text, 0, QR_ECLEVEL_M,
                                     QR_MODE_8, 1);
    if (qr && qr->width > 0) {
        int quiet = 2;
        double mod = (side - 12.0) / (double)(qr->width + quiet * 2);
        double start_x = ox + 6.0 + quiet * mod;
        double start_y = oy + 6.0 + quiet * mod;

        cairo_set_source_rgb(cr, 0x11 / 255.0, 0x18 / 255.0, 0x27 / 255.0);
        for (int y = 0; y < qr->width; y++) {
            for (int x = 0; x < qr->width; x++) {
                if (qr->data[y * qr->width + x] & 1) {
                    cairo_rectangle(cr,
                        start_x + x * mod,
                        start_y + y * mod,
                        mod + 0.2, mod + 0.2);
                }
            }
        }
        cairo_fill(cr);
        QRcode_free(qr);
        return FALSE;
    }
    if (qr) QRcode_free(qr);
#endif

    /* Fallback text indicator when libqrencode isn't linked */
    cairo_set_source_rgb(cr, 0x6B / 255.0, 0x72 / 255.0, 0x80 / 255.0);
    cairo_select_font_face(cr, "sans-serif", CAIRO_FONT_SLANT_NORMAL,
                           CAIRO_FONT_WEIGHT_BOLD);
    cairo_set_font_size(cr, 11.0);
    cairo_text_extents_t ext;
    cairo_text_extents(cr, "QR Ready", &ext);
    cairo_move_to(cr, ox + (side - ext.width) / 2.0,
                  oy + (side + ext.height) / 2.0);
    cairo_show_text(cr, "QR Ready");
    return FALSE;
}

static void qr_destroy(GtkWidget *w, gpointer data)
{
    (void)w;
    VxQrData *qd = data;
    g_free(qd->text);
    g_free(qd);
}

GtkWidget *vx_qr_widget_new(int size_px)
{
    if (size_px < 64) size_px = 112;
    GtkWidget *da = gtk_drawing_area_new();
    gtk_widget_set_size_request(da, size_px, size_px);
    gtk_widget_set_halign(da, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(da, GTK_ALIGN_CENTER);

    VxQrData *qd = g_new0(VxQrData, 1);
    qd->size_px = size_px;
    g_object_set_data(G_OBJECT(da), "vx-qr", qd);
    g_signal_connect(da, "draw", G_CALLBACK(qr_draw), qd);
    g_signal_connect(da, "destroy", G_CALLBACK(qr_destroy), qd);
    return da;
}

void vx_qr_widget_set_text(GtkWidget *qr, const char *text)
{
    if (!qr) return;
    VxQrData *qd = g_object_get_data(G_OBJECT(qr), "vx-qr");
    if (!qd) return;
    g_free(qd->text);
    qd->text = (text && *text) ? g_strdup(text) : NULL;
    gtk_widget_queue_draw(qr);
}

/* ── Damped Harmonic Spring Animator ───────────────────────── */

struct VxSpring {
    GtkWidget       *host;
    double           value;
    double           target;
    double           velocity;
    double           stiffness;
    double           damping;
    double           mass;
    gint64           last_us;
    guint            tick_id;
    VxSpringCallback cb;
    gpointer         data;
};

static gboolean spring_step(GtkWidget *widget, GdkFrameClock *clock,
                            gpointer user_data)
{
    (void)widget;
    VxSpring *sp = user_data;
    gint64 now_us = gdk_frame_clock_get_frame_time(clock);
    double dt = 0.016;
    if (sp->last_us > 0) {
        dt = (double)(now_us - sp->last_us) / 1000000.0;
        if (dt > 0.05) dt = 0.05;
        if (dt < 0.001) dt = 0.001;
    }
    sp->last_us = now_us;

    /* Semi-implicit Euler integration in 4 substeps for rock-solid stability */
    int sub = 4;
    double sdt = dt / (double)sub;
    for (int i = 0; i < sub; i++) {
        double disp = sp->value - sp->target;
        double force = -sp->stiffness * disp - sp->damping * sp->velocity;
        double accel = force / sp->mass;
        sp->velocity += accel * sdt;
        sp->value += sp->velocity * sdt;
    }

    gboolean done = (fabs(sp->value - sp->target) < 0.35 &&
                     fabs(sp->velocity) < 1.0);
    if (done) {
        sp->value = sp->target;
        sp->velocity = 0.0;
        sp->tick_id = 0;
        sp->last_us = 0;
    }
    if (sp->cb)
        sp->cb(sp->value, done, sp->data);
    return done ? G_SOURCE_REMOVE : G_SOURCE_CONTINUE;
}

VxSpring *vx_spring_new(GtkWidget *host, double initial,
                        double stiffness, double damping, double mass,
                        VxSpringCallback cb, gpointer data)
{
    VxSpring *sp = g_new0(VxSpring, 1);
    sp->host      = host;
    sp->value     = initial;
    sp->target    = initial;
    sp->stiffness = stiffness > 0 ? stiffness : VX_SPRING_STIFFNESS;
    sp->damping   = damping > 0 ? damping : VX_SPRING_DAMPING;
    sp->mass      = mass > 0 ? mass : VX_SPRING_MASS;
    sp->cb        = cb;
    sp->data      = data;
    return sp;
}

void vx_spring_set_target(VxSpring *sp, double target)
{
    if (!sp) return;
    sp->target = target;
    if (!vx_animations_enabled() || !sp->host ||
        !gtk_widget_get_realized(sp->host)) {
        if (sp->tick_id && sp->host) {
            gtk_widget_remove_tick_callback(sp->host, sp->tick_id);
            sp->tick_id = 0;
        }
        sp->value = target;
        sp->velocity = 0.0;
        sp->last_us = 0;
        if (sp->cb) sp->cb(sp->value, TRUE, sp->data);
        return;
    }
    if (!sp->tick_id) {
        sp->last_us = 0;
        sp->tick_id = gtk_widget_add_tick_callback(
            sp->host, spring_step, sp, NULL);
    }
}

double vx_spring_get_value(const VxSpring *sp)
{
    return sp ? sp->value : 0.0;
}

void vx_spring_free(VxSpring *sp)
{
    if (!sp) return;
    if (sp->tick_id && sp->host) {
        gtk_widget_remove_tick_callback(sp->host, sp->tick_id);
        sp->tick_id = 0;
    }
    g_free(sp);
}
