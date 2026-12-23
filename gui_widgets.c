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

#include "gui_widgets.h"

#include <math.h>
#include <time.h>

/* ══════════════════════════════════════════════════════════════
 * 1. Recessed Stone Bezel (#ECEFF2, 14px, 3px pad, 3px gap)
 *    Left cap:  + Select Files (Machined Deep Ink, 11px)
 *    Right cap: ▾ (Tactile White Cap, 11px) -> trigger popover
 * ══════════════════════════════════════════════════════════════ */

typedef struct {
    GtkWidget *popover;
    GCallback  on_add_folder;
    GCallback  on_paste_clipboard;
    GCallback  on_import_vault;
    gpointer   user_data;
} VxSplitData;

static void on_split_menu_folder(GtkButton *b, gpointer data)
{
    VxSplitData *sd = data;
    gtk_popover_popdown(GTK_POPOVER(sd->popover));
    if (sd->on_add_folder)
        ((void (*)(GtkButton *, gpointer))sd->on_add_folder)(b, sd->user_data);
}

static void on_split_menu_paste(GtkButton *b, gpointer data)
{
    VxSplitData *sd = data;
    gtk_popover_popdown(GTK_POPOVER(sd->popover));
    if (sd->on_paste_clipboard)
        ((void (*)(GtkButton *, gpointer))sd->on_paste_clipboard)(
            b, sd->user_data);
}

static void on_split_menu_vault(GtkButton *b, gpointer data)
{
    VxSplitData *sd = data;
    gtk_popover_popdown(GTK_POPOVER(sd->popover));
    if (sd->on_import_vault)
        ((void (*)(GtkButton *, gpointer))sd->on_import_vault)(
            b, sd->user_data);
}

static GtkWidget *make_menu_row(const char *icon_name, const char *label)
{
    GtkWidget *b = gtk_button_new();
    gtk_style_context_add_class(
        gtk_widget_get_style_context(b), "vx-menu-item");
    GtkWidget *hb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 9);
    GtkWidget *ic = gtk_image_new_from_icon_name(
        icon_name, GTK_ICON_SIZE_MENU);
    GtkWidget *lb = gtk_label_new(label);
    gtk_label_set_xalign(GTK_LABEL(lb), 0.0);
    gtk_box_pack_start(GTK_BOX(hb), ic, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), lb, TRUE, TRUE, 0);
    gtk_container_add(GTK_CONTAINER(b), hb);
    return b;
}

GtkWidget *vx_split_add_button_new(const VxSplitAddCallbacks *cbs)
{
    /* Unified tactile white split button directly on surface (zero outer wrapper box) */
    GtkWidget *split = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(split), "vx-unified-split");
    gtk_widget_set_size_request(split, -1, 38);

    /* Primary segment: + Select Files (white tactile, never competing dark fill) */
    GtkWidget *main_btn = vx_icon_btn_new(
        "list-add-symbolic", "Select Files", "vx-split-main");
    gtk_widget_set_tooltip_text(main_btn, "Select files to encrypt and share");
    if (cbs && cbs->on_add_files)
        g_signal_connect(main_btn, "clicked",
                         cbs->on_add_files, cbs->user_data);

    /* Crisp 1px #E5E7EB vertical divider */
    GtkWidget *vdiv = gtk_separator_new(GTK_ORIENTATION_VERTICAL);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(vdiv), "vx-split-divider");

    /* Chevron Menu Button */
    GtkWidget *menu_btn = gtk_menu_button_new();
    gtk_style_context_add_class(
        gtk_widget_get_style_context(menu_btn), "vx-split-chev");
    GtkWidget *chev = gtk_image_new_from_icon_name(
        "pan-down-symbolic", GTK_ICON_SIZE_MENU);
    gtk_container_add(GTK_CONTAINER(menu_btn), chev);
    gtk_widget_set_tooltip_text(menu_btn, "Select Folder or Paste Clipboard");

    /* Trigger-anchored popover */
    GtkWidget *pop = gtk_popover_new(menu_btn);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(pop), "vx-popover-menu");
    gtk_popover_set_position(GTK_POPOVER(pop), GTK_POS_BOTTOM);

    GtkWidget *mbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_size_request(mbox, 206, -1);

    VxSplitData *sd = g_new0(VxSplitData, 1);
    sd->popover            = pop;
    sd->on_add_folder      = cbs ? cbs->on_add_folder : NULL;
    sd->on_paste_clipboard = cbs ? cbs->on_paste_clipboard : NULL;
    sd->on_import_vault    = cbs ? cbs->on_import_vault : NULL;
    sd->user_data          = cbs ? cbs->user_data : NULL;
    g_object_set_data_full(G_OBJECT(split), "vx-split-data", sd, g_free);

    GtkWidget *folder_item = make_menu_row(
        "folder-new-symbolic", "Select Folder");
    g_signal_connect(folder_item, "clicked",
                     G_CALLBACK(on_split_menu_folder), sd);
    gtk_box_pack_start(GTK_BOX(mbox), folder_item, FALSE, FALSE, 0);

    GtkWidget *paste_item = make_menu_row(
        "edit-paste-symbolic", "Paste Clipboard");
    g_signal_connect(paste_item, "clicked",
                     G_CALLBACK(on_split_menu_paste), sd);
    gtk_box_pack_start(GTK_BOX(mbox), paste_item, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(mbox),
        gtk_separator_new(GTK_ORIENTATION_HORIZONTAL), FALSE, FALSE, 3);

    GtkWidget *vault_item = make_menu_row(
        "channel-secure-symbolic", "Import from Vault");
    g_signal_connect(vault_item, "clicked",
                     G_CALLBACK(on_split_menu_vault), sd);
    gtk_box_pack_start(GTK_BOX(mbox), vault_item, FALSE, FALSE, 0);

    gtk_widget_show_all(mbox);
    gtk_container_add(GTK_CONTAINER(pop), mbox);
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(menu_btn), pop);

    gtk_box_pack_start(GTK_BOX(split), main_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(split), vdiv, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(split), menu_btn, FALSE, FALSE, 0);
    return split;
}

/* ══════════════════════════════════════════════════════════════
 * 2. Morphing Server Pill inside 18px Frosted Floating Dock
 *    Idle:     [ ▶ Start Sharing ]  (Machined Forest Green)
 *    Starting: [ ⟳ Encrypting... ]  (Amber bevel cap)
 *    Live:     [ ● Live 00:00 ]  [ Copy ]  [ QR ]  [ ■ Stop ]
 *              (4px gaps, 13px concentric inner caps)
 * ══════════════════════════════════════════════════════════════ */

typedef struct {
    GtkWidget         *stack;
    GtkWidget         *spinner;
    GtkWidget         *pulse;
    GtkWidget         *timer_lbl;
    GtkWidget         *copy_btn;
    GtkWidget         *copy_icon_stack;
    GtkWidget         *copy_lbl;
    VxServerPillState  state;
    time_t             live_since;
    guint              timer_id;
    guint              copy_reset_id;
} VxPillData;

static gboolean pill_timer_tick(gpointer data)
{
    GtkWidget *pill = data;
    VxPillData *pd = g_object_get_data(G_OBJECT(pill), "vx-pill");
    if (!pd || pd->state != VX_SERVER_LIVE)
        return G_SOURCE_REMOVE;

    time_t elapsed = time(NULL) - pd->live_since;
    if (elapsed < 0) elapsed = 0;
    int h = (int)(elapsed / 3600);
    int m = (int)((elapsed % 3600) / 60);
    int s = (int)(elapsed % 60);
    char buf[48];
    if (h > 0)
        snprintf(buf, sizeof(buf), "Live %02d:%02d:%02d", h, m, s);
    else
        snprintf(buf, sizeof(buf), "Live %02d:%02d", m, s);
    gtk_label_set_text(GTK_LABEL(pd->timer_lbl), buf);
    return G_SOURCE_CONTINUE;
}

static gboolean pill_copy_reset(gpointer data)
{
    GtkWidget *pill = data;
    VxPillData *pd = g_object_get_data(G_OBJECT(pill), "vx-pill");
    if (pd) {
        gtk_label_set_text(GTK_LABEL(pd->copy_lbl), "Copy");
        gtk_stack_set_visible_child_name(
            GTK_STACK(pd->copy_icon_stack), "copy");
        gtk_style_context_remove_class(
            gtk_widget_get_style_context(pd->copy_btn), "vx-cap-copied");
        pd->copy_reset_id = 0;
    }
    return G_SOURCE_REMOVE;
}

static void pill_destroy(GtkWidget *w, gpointer data)
{
    (void)w;
    VxPillData *pd = data;
    if (pd->timer_id) {
        g_source_remove(pd->timer_id);
        pd->timer_id = 0;
    }
    if (pd->copy_reset_id) {
        g_source_remove(pd->copy_reset_id);
        pd->copy_reset_id = 0;
    }
    g_free(pd);
}

GtkWidget *vx_server_pill_new(const VxServerPillCallbacks *cbs)
{
    /* Standalone control sitting directly on workspace surface (zero outer wrapper box) */
    GtkWidget *stack = gtk_stack_new();
    gtk_style_context_add_class(
        gtk_widget_get_style_context(stack), "vx-server-pill");
    gtk_stack_set_transition_type(
        GTK_STACK(stack), GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(GTK_STACK(stack), 120);
    gtk_stack_set_homogeneous(GTK_STACK(stack), FALSE);

    VxPillData *pd = g_new0(VxPillData, 1);
    pd->stack = stack;
    pd->state = VX_SERVER_IDLE;

    /* State 1: Idle [ ▶ Start Sharing ] (Standalone Machined Forest Green, 10px, 38px h) */
    GtkWidget *idle_btn = vx_icon_btn_new(
        "media-playback-start-symbolic", "Start Sharing", "vx-start-primary");
    gtk_widget_set_size_request(idle_btn, -1, 38);
    gtk_widget_set_tooltip_text(idle_btn, "Encrypt queued files and start Tor hidden service");
    if (cbs && cbs->on_start)
        g_signal_connect(idle_btn, "clicked",
                         cbs->on_start, cbs->user_data);
    gtk_stack_add_named(GTK_STACK(stack), idle_btn, "idle");

    /* State 2: Starting [ ⟳ Encrypting... ] */
    GtkWidget *start_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(start_box), "vx-server-pill-starting");
    gtk_widget_set_halign(start_box, GTK_ALIGN_CENTER);
    pd->spinner = gtk_spinner_new();
    gtk_box_pack_start(GTK_BOX(start_box), pd->spinner, FALSE, FALSE, 0);
    GtkWidget *start_lbl = gtk_label_new("Encrypting...");
    gtk_box_pack_start(GTK_BOX(start_box), start_lbl, FALSE, FALSE, 0);
    gtk_stack_add_named(GTK_STACK(stack), start_box, "starting");

    /* State 3: Live [ ● Live 00:00 ]  [ Copy ]  [ QR ]  [ ■ Stop ] (4px gap) */
    GtkWidget *live_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);

    GtkWidget *status_seg = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(status_seg), "vx-pill-live-status");
    pd->pulse = vx_status_pulse_new(VX_PULSE_ACTIVE, 10);
    pd->timer_lbl = gtk_label_new("Live 00:00");
    gtk_box_pack_start(GTK_BOX(status_seg), pd->pulse, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(status_seg), pd->timer_lbl, FALSE, FALSE, 0);

    /* Copy tactile white cap with 150ms crossfade icon swap into emerald check */
    pd->copy_btn = gtk_button_new();
    GtkStyleContext *csc = gtk_widget_get_style_context(pd->copy_btn);
    gtk_style_context_add_class(csc, "vx-cap-white");
    gtk_style_context_add_class(csc, "vx-pill-inner-cap");
    gtk_widget_set_tooltip_text(pd->copy_btn, "Copy active share link");

    GtkWidget *copy_hb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 5);
    pd->copy_icon_stack = gtk_stack_new();
    gtk_stack_set_transition_type(
        GTK_STACK(pd->copy_icon_stack), GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(GTK_STACK(pd->copy_icon_stack), 150);
    gtk_stack_add_named(GTK_STACK(pd->copy_icon_stack),
        gtk_image_new_from_icon_name("edit-copy-symbolic", GTK_ICON_SIZE_MENU),
        "copy");
    gtk_stack_add_named(GTK_STACK(pd->copy_icon_stack),
        gtk_image_new_from_icon_name("emblem-ok-symbolic", GTK_ICON_SIZE_MENU),
        "done");
    gtk_stack_set_visible_child_name(GTK_STACK(pd->copy_icon_stack), "copy");
    pd->copy_lbl = gtk_label_new("Copy");
    gtk_box_pack_start(GTK_BOX(copy_hb), pd->copy_icon_stack, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(copy_hb), pd->copy_lbl, FALSE, FALSE, 0);
    gtk_container_add(GTK_CONTAINER(pd->copy_btn), copy_hb);
    if (cbs && cbs->on_copy)
        g_signal_connect(pd->copy_btn, "clicked",
                         cbs->on_copy, cbs->user_data);

    /* QR tactile white cap (opens Share Link & QR drawer tab) */
    GtkWidget *qr_btn = vx_icon_btn_new(
        "view-grid-symbolic", "QR", "vx-cap-white");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(qr_btn), "vx-pill-inner-cap");
    gtk_widget_set_tooltip_text(qr_btn, "Show Share Link & QR code");
    if (cbs && cbs->on_qr)
        g_signal_connect(qr_btn, "clicked", cbs->on_qr, cbs->user_data);

    /* Stop machined crimson cap (separated by 4px gap) */
    GtkWidget *stop_btn = vx_icon_btn_new(
        "media-playback-stop-symbolic", "Stop", "vx-cap-crimson");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(stop_btn), "vx-pill-inner-cap");
    gtk_widget_set_tooltip_text(stop_btn, "Stop sharing and close onion service");
    if (cbs && cbs->on_stop)
        g_signal_connect(stop_btn, "clicked", cbs->on_stop, cbs->user_data);

    gtk_box_pack_start(GTK_BOX(live_box), status_seg, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(live_box), pd->copy_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(live_box), qr_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(live_box), stop_btn, FALSE, FALSE, 0);
    gtk_stack_add_named(GTK_STACK(stack), live_box, "live");

    gtk_stack_set_visible_child_name(GTK_STACK(stack), "idle");

    g_object_set_data(G_OBJECT(stack), "vx-pill", pd);
    g_signal_connect(stack, "destroy", G_CALLBACK(pill_destroy), pd);
    return stack;
}

void vx_server_pill_set_state(GtkWidget *pill, VxServerPillState state)
{
    if (!pill) return;
    VxPillData *pd = g_object_get_data(G_OBJECT(pill), "vx-pill");
    if (!pd) return;

    pd->state = state;
    if (pd->timer_id) {
        g_source_remove(pd->timer_id);
        pd->timer_id = 0;
    }

    switch (state) {
    case VX_SERVER_IDLE:
        gtk_spinner_stop(GTK_SPINNER(pd->spinner));
        gtk_stack_set_visible_child_name(GTK_STACK(pd->stack), "idle");
        break;
    case VX_SERVER_STARTING:
        gtk_spinner_start(GTK_SPINNER(pd->spinner));
        gtk_stack_set_visible_child_name(GTK_STACK(pd->stack), "starting");
        break;
    case VX_SERVER_LIVE:
        gtk_spinner_stop(GTK_SPINNER(pd->spinner));
        pd->live_since = time(NULL);
        gtk_label_set_text(GTK_LABEL(pd->timer_lbl), "Live 00:00");
        pd->timer_id = g_timeout_add(1000, pill_timer_tick, pill);
        gtk_stack_set_visible_child_name(GTK_STACK(pd->stack), "live");
        break;
    }
}

VxServerPillState vx_server_pill_get_state(GtkWidget *pill)
{
    if (!pill) return VX_SERVER_IDLE;
    VxPillData *pd = g_object_get_data(G_OBJECT(pill), "vx-pill");
    return pd ? pd->state : VX_SERVER_IDLE;
}

void vx_server_pill_flash_copied(GtkWidget *pill)
{
    if (!pill) return;
    VxPillData *pd = g_object_get_data(G_OBJECT(pill), "vx-pill");
    if (!pd) return;
    gtk_stack_set_transition_duration(
        GTK_STACK(pd->copy_icon_stack), vx_animations_enabled() ? 150 : 0);
    gtk_label_set_text(GTK_LABEL(pd->copy_lbl), "Copied");
    gtk_stack_set_visible_child_name(
        GTK_STACK(pd->copy_icon_stack), "done");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(pd->copy_btn), "vx-cap-copied");
    if (pd->copy_reset_id)
        g_source_remove(pd->copy_reset_id);
    pd->copy_reset_id = g_timeout_add(1600, pill_copy_reset, pill);
}

/* ══════════════════════════════════════════════════════════════
 * 3. Frosted Floating Selection Dock (18px outer, 5px pad -> 13px)
 * ══════════════════════════════════════════════════════════════ */

typedef struct {
    GtkWidget *count_lbl;
    GtkWidget *remove_btn;
} VxDockData;

GtkWidget *vx_selection_dock_new(GCallback on_remove, GCallback on_clear,
                                 gpointer user_data)
{
    GtkWidget *rev = gtk_revealer_new();
    gtk_revealer_set_transition_type(
        GTK_REVEALER(rev), GTK_REVEALER_TRANSITION_TYPE_SLIDE_UP);
    gtk_revealer_set_transition_duration(GTK_REVEALER(rev), 180);
    gtk_revealer_set_reveal_child(GTK_REVEALER(rev), FALSE);
    gtk_widget_set_halign(rev, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(rev, GTK_ALIGN_END);

    GtkWidget *pill = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_style_context_add_class(
        gtk_widget_get_style_context(pill), "vx-selection-dock");

    VxDockData *dd = g_new0(VxDockData, 1);

    GtkWidget *dot = vx_status_pulse_new(VX_PULSE_READY, 10);
    dd->count_lbl = gtk_label_new("0 queued");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(dd->count_lbl), "vx-dock-count");

    dd->remove_btn = vx_icon_btn_new(
        "user-trash-symbolic", "Remove", "vx-cap-white");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(dd->remove_btn), "vx-pill-inner-cap");
    if (on_remove)
        g_signal_connect(dd->remove_btn, "clicked", on_remove, user_data);

    GtkWidget *clear_btn = vx_btn_new("Clear All", "danger-ghost-btn");
    if (on_clear)
        g_signal_connect(clear_btn, "clicked", on_clear, user_data);

    gtk_box_pack_start(GTK_BOX(pill), dot, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(pill), dd->count_lbl, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(pill), dd->remove_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(pill), clear_btn, FALSE, FALSE, 0);

    gtk_container_add(GTK_CONTAINER(rev), pill);
    g_object_set_data_full(G_OBJECT(rev), "vx-dock", dd, g_free);
    return rev;
}

void vx_selection_dock_update(GtkWidget *dock_revealer,
                              int selected_count, int total_count)
{
    if (!dock_revealer) return;
    VxDockData *dd = g_object_get_data(G_OBJECT(dock_revealer), "vx-dock");
    if (!dd) return;

    char txt[64];
    if (selected_count > 0) {
        snprintf(txt, sizeof(txt), "%d Selected", selected_count);
        gtk_widget_set_sensitive(dd->remove_btn, TRUE);
    } else if (total_count > 0) {
        snprintf(txt, sizeof(txt), "%d %s", total_count,
                 total_count == 1 ? "File Queued" : "Files Queued");
        gtk_widget_set_sensitive(dd->remove_btn, TRUE);
    } else {
        snprintf(txt, sizeof(txt), "0 queued");
        gtk_widget_set_sensitive(dd->remove_btn, FALSE);
    }
    gtk_label_set_text(GTK_LABEL(dd->count_lbl), txt);
    gtk_revealer_set_reveal_child(GTK_REVEALER(dock_revealer),
                                  total_count > 0);
}

/* ══════════════════════════════════════════════════════════════
 * 4. Reusable Animated Copy Keycap (150ms crossfade + emerald pulse)
 * ══════════════════════════════════════════════════════════════ */

typedef struct {
    GtkWidget *btn;
    GtkWidget *icon_stack;
    GtkWidget *label;
    char      *idle_text;
    guint      reset_id;
} VxCopyCapData;

static gboolean copy_cap_reset(gpointer data)
{
    VxCopyCapData *cd = data;
    if (cd->label)
        gtk_label_set_text(GTK_LABEL(cd->label), cd->idle_text);
    if (cd->icon_stack)
        gtk_stack_set_visible_child_name(
            GTK_STACK(cd->icon_stack), "copy");
    if (cd->btn)
        gtk_style_context_remove_class(
            gtk_widget_get_style_context(cd->btn), "vx-cap-copied");
    cd->reset_id = 0;
    return G_SOURCE_REMOVE;
}

static void copy_cap_destroy(GtkWidget *w, gpointer data)
{
    (void)w;
    VxCopyCapData *cd = data;
    if (cd->reset_id) {
        g_source_remove(cd->reset_id);
        cd->reset_id = 0;
    }
    g_free(cd->idle_text);
    g_free(cd);
}

GtkWidget *vx_copy_cap_new(const char *label, gboolean inner_pill,
                           GCallback on_click, gpointer user_data)
{
    const char *txt = (label && *label) ? label : "Copy";
    GtkWidget *btn = gtk_button_new();
    GtkStyleContext *sc = gtk_widget_get_style_context(btn);
    gtk_style_context_add_class(sc, "vx-cap-white");
    if (inner_pill)
        gtk_style_context_add_class(sc, "vx-pill-inner-cap");

    VxCopyCapData *cd = g_new0(VxCopyCapData, 1);
    cd->btn       = btn;
    cd->idle_text = g_strdup(txt);

    GtkWidget *hb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 5);
    cd->icon_stack = gtk_stack_new();
    gtk_stack_set_transition_type(
        GTK_STACK(cd->icon_stack), GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(GTK_STACK(cd->icon_stack), 150);
    gtk_stack_add_named(GTK_STACK(cd->icon_stack),
        gtk_image_new_from_icon_name("edit-copy-symbolic", GTK_ICON_SIZE_MENU),
        "copy");
    gtk_stack_add_named(GTK_STACK(cd->icon_stack),
        gtk_image_new_from_icon_name("emblem-ok-symbolic", GTK_ICON_SIZE_MENU),
        "done");
    gtk_stack_set_visible_child_name(GTK_STACK(cd->icon_stack), "copy");

    cd->label = gtk_label_new(txt);
    gtk_box_pack_start(GTK_BOX(hb), cd->icon_stack, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), cd->label, FALSE, FALSE, 0);
    gtk_container_add(GTK_CONTAINER(btn), hb);

    if (on_click)
        g_signal_connect(btn, "clicked", on_click, user_data);

    g_object_set_data(G_OBJECT(btn), "vx-copy-cap", cd);
    g_signal_connect(btn, "destroy", G_CALLBACK(copy_cap_destroy), cd);
    return btn;
}

void vx_copy_cap_flash(GtkWidget *copy_btn)
{
    if (!copy_btn) return;
    VxCopyCapData *cd = g_object_get_data(G_OBJECT(copy_btn), "vx-copy-cap");
    if (!cd) return;
    gtk_stack_set_transition_duration(
        GTK_STACK(cd->icon_stack), vx_animations_enabled() ? 150 : 0);
    gtk_label_set_text(GTK_LABEL(cd->label), "Copied");
    gtk_stack_set_visible_child_name(GTK_STACK(cd->icon_stack), "done");
    gtk_style_context_add_class(
        gtk_widget_get_style_context(copy_btn), "vx-cap-copied");
    if (cd->reset_id)
        g_source_remove(cd->reset_id);
    cd->reset_id = g_timeout_add(1600, copy_cap_reset, cd);
}

/* ══════════════════════════════════════════════════════════════
 * 5. Magnetic Dropzone (Cairo animated dashed border)
 * ══════════════════════════════════════════════════════════════ */

typedef struct {
    gboolean           drag_over;
    gboolean           compact;
    double             hover_progress;
    double             dash_offset;
    guint              tick_id;
    VxSpring          *lift_spring;
    VxDropUrisCallback on_drop;
    gpointer           user_data;
} VxDropData;

static void drop_rounded_rect(cairo_t *cr, double x, double y,
                              double w, double h, double r)
{
    if (w <= 0 || h <= 0) return;
    cairo_new_sub_path(cr);
    cairo_arc(cr, x + w - r, y + r, r, -G_PI / 2.0, 0);
    cairo_arc(cr, x + w - r, y + h - r, r, 0, G_PI / 2.0);
    cairo_arc(cr, x + r, y + h - r, r, G_PI / 2.0, G_PI);
    cairo_arc(cr, x + r, y + r, r, G_PI, 3.0 * G_PI / 2.0);
    cairo_close_path(cr);
}

static gboolean dropzone_draw(GtkWidget *w, cairo_t *cr, gpointer data)
{
    VxDropData *dd = data;
    int aw = gtk_widget_get_allocated_width(w);
    int ah = gtk_widget_get_allocated_height(w);
    if (aw <= 6 || ah <= 6) return FALSE;

    double t = dd->hover_progress;
    double inset = 2.0 + (1.0 - t) * (dd->compact ? 0.0 : 1.0);
    double r = 12.0;

    double bg_r = (0xF9 * (1 - t) + 0xE9 * t) / 255.0;
    double bg_g = (0xFA * (1 - t) + 0xF5 * t) / 255.0;
    double bg_b = (0xFB * (1 - t) + 0xEC * t) / 255.0;

    drop_rounded_rect(cr, inset, inset,
                      aw - 2 * inset, ah - 2 * inset, r);
    cairo_set_source_rgb(cr, bg_r, bg_g, bg_b);
    cairo_fill_preserve(cr);

    double br = (0xD1 * (1 - t) + 0x15 * t) / 255.0;
    double bg = (0xD5 * (1 - t) + 0x80 * t) / 255.0;
    double bb = (0xDB * (1 - t) + 0x3D * t) / 255.0;

    double dashes[] = { 7.0, 5.0 };
    cairo_set_dash(cr, dashes, 2, dd->dash_offset);
    cairo_set_line_width(cr, 1.5 + 0.7 * t);
    cairo_set_source_rgb(cr, br, bg, bb);
    cairo_stroke(cr);
    return FALSE;
}

static void on_drop_spring(double val, gboolean done, gpointer data)
{
    (void)done;
    GtkWidget *w = data;
    VxDropData *dd = g_object_get_data(G_OBJECT(w), "vx-drop");
    if (!dd) return;
    if (val < 0.0) val = 0.0;
    if (val > 1.0) val = 1.0;
    dd->hover_progress = val;
    gtk_widget_queue_draw(w);
}

static gboolean drop_dash_tick(gpointer data)
{
    GtkWidget *w = data;
    VxDropData *dd = g_object_get_data(G_OBJECT(w), "vx-drop");
    if (!dd || !dd->drag_over) {
        if (dd) dd->tick_id = 0;
        return G_SOURCE_REMOVE;
    }
    if (vx_animations_enabled()) {
        dd->dash_offset -= 0.9;
        if (dd->dash_offset < -24.0) dd->dash_offset += 24.0;
        gtk_widget_queue_draw(w);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean on_drop_motion(GtkWidget *w, GdkDragContext *ctx,
                               int x, int y, guint t, gpointer data)
{
    (void)x; (void)y;
    VxDropData *dd = data;
    if (!dd->drag_over) {
        dd->drag_over = TRUE;
        vx_spring_set_target(dd->lift_spring, 1.0);
        if (!dd->tick_id)
            dd->tick_id = g_timeout_add(33, drop_dash_tick, w);
    }
    gdk_drag_status(ctx, GDK_ACTION_COPY, t);
    return TRUE;
}

static void on_drop_leave(GtkWidget *w, GdkDragContext *ctx,
                          guint t, gpointer data)
{
    (void)w; (void)ctx; (void)t;
    VxDropData *dd = data;
    dd->drag_over = FALSE;
    vx_spring_set_target(dd->lift_spring, 0.0);
}

static void on_drop_received(GtkWidget *w, GdkDragContext *ctx,
                             int x, int y, GtkSelectionData *sel,
                             guint info, guint t, gpointer data)
{
    (void)w; (void)x; (void)y; (void)info;
    VxDropData *dd = data;
    dd->drag_over = FALSE;
    vx_spring_set_target(dd->lift_spring, 0.0);

    char **uris = gtk_selection_data_get_uris(sel);
    if (uris && dd->on_drop)
        dd->on_drop(uris, dd->user_data);
    if (uris)
        g_strfreev(uris);
    gtk_drag_finish(ctx, TRUE, FALSE, t);
}

static void drop_destroy(GtkWidget *w, gpointer data)
{
    (void)w;
    VxDropData *dd = data;
    if (dd->tick_id) {
        g_source_remove(dd->tick_id);
        dd->tick_id = 0;
    }
    vx_spring_free(dd->lift_spring);
    g_free(dd);
}

GtkWidget *vx_magnetic_dropzone_new(GtkWidget *child, gboolean compact,
                                    VxDropUrisCallback on_drop,
                                    gpointer user_data)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_app_paintable(box, TRUE);
    if (compact) {
        gtk_widget_set_margin_bottom(box, 6);
        gtk_container_set_border_width(GTK_CONTAINER(box), 10);
    } else {
        gtk_container_set_border_width(GTK_CONTAINER(box), 28);
    }

    VxDropData *dd = g_new0(VxDropData, 1);
    dd->compact     = compact;
    dd->on_drop     = on_drop;
    dd->user_data   = user_data;
    dd->lift_spring = vx_spring_new(
        box, 0.0, VX_SPRING_STIFFNESS, VX_SPRING_DAMPING, VX_SPRING_MASS,
        on_drop_spring, box);

    g_object_set_data(G_OBJECT(box), "vx-drop", dd);

    GtkTargetEntry targets[] = { { "text/uri-list", 0, 0 } };
    gtk_drag_dest_set(box, GTK_DEST_DEFAULT_ALL, targets, 1, GDK_ACTION_COPY);

    g_signal_connect(box, "draw", G_CALLBACK(dropzone_draw), dd);
    g_signal_connect(box, "drag-motion", G_CALLBACK(on_drop_motion), dd);
    g_signal_connect(box, "drag-leave", G_CALLBACK(on_drop_leave), dd);
    g_signal_connect(box, "drag-data-received",
                     G_CALLBACK(on_drop_received), dd);
    g_signal_connect(box, "destroy", G_CALLBACK(drop_destroy), dd);

    if (child)
        gtk_box_pack_start(GTK_BOX(box), child, TRUE, TRUE, 0);
    return box;
}
