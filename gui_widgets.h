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

#ifndef GUI_WIDGETS_H
#define GUI_WIDGETS_H

#include "app.h"
#include "gui_primitives.h"

/* ── 1. Recessed Stone Bezel Keycap Group: [ + Select Files ] [ ▾ ] ── */
typedef struct {
    GCallback on_add_files;
    GCallback on_add_folder;
    GCallback on_paste_clipboard;
    GCallback on_import_vault;
    gpointer  user_data;
} VxSplitAddCallbacks;

GtkWidget *vx_split_add_button_new(const VxSplitAddCallbacks *cbs);

/* ── 2. Morphing Server Pill inside 18px Frosted Floating Dock ── */
typedef enum {
    VX_SERVER_IDLE = 0,
    VX_SERVER_STARTING,
    VX_SERVER_LIVE
} VxServerPillState;

typedef struct {
    GCallback on_start;
    GCallback on_copy;
    GCallback on_qr;
    GCallback on_stop;
    gpointer  user_data;
} VxServerPillCallbacks;

GtkWidget        *vx_server_pill_new(const VxServerPillCallbacks *cbs);
void              vx_server_pill_set_state(GtkWidget *pill,
                                           VxServerPillState state);
VxServerPillState vx_server_pill_get_state(GtkWidget *pill);
void              vx_server_pill_flash_copied(GtkWidget *pill);

/* ── 3. Frosted Floating Selection Dock (18px outer, 5px pad) ─ */
GtkWidget *vx_selection_dock_new(GCallback on_remove, GCallback on_clear,
                                 gpointer user_data);
void       vx_selection_dock_update(GtkWidget *dock_revealer,
                                    int selected_count, int total_count);

/* ── 4. Reusable Animated Copy Keycap (150ms emerald check swap) ── */
GtkWidget *vx_copy_cap_new(const char *label, gboolean inner_pill,
                           GCallback on_click, gpointer user_data);
void       vx_copy_cap_flash(GtkWidget *copy_btn);

/* ── 5. Magnetic Dropzone (Cairo marching dashed border) ───── */
typedef void (*VxDropUrisCallback)(char **uris, gpointer user_data);

GtkWidget *vx_magnetic_dropzone_new(GtkWidget *child, gboolean compact,
                                    VxDropUrisCallback on_drop,
                                    gpointer user_data);

#endif /* GUI_WIDGETS_H */
